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
| Extensie: EDR-lite faza 1 — ransomware, T1486 (politica v5) | DONE | regula în agent (fereastră glisantă de 10 s peste FIM, entropie, extensii, notă), eveniment generic `Behavior` cu `ProcessRef`, incident `behavior_ransomware` (migrația `0007`), probă inertă ca proces separat, redare în consolă; pas nou în harness; procesul neatribuit (faza 2) |
| Extensie: EDR-lite faza 3 — rețea, C2, beaconing, izolarea gazdei (tot politica v5) | DONE | senzor `/proc/net/{tcp,tcp6,udp,udp6}` fără privilegii, socket-uri atribuite după inode numai proceselor din perimetru; `c2_connection` (lista locală de threat intel; T1071.001 din intrare + T1571 observat), `beaconing` (≥ 4 conexiuni, jitter ≤ 25%; T1071); izolarea de rețea simulată, persistată de agent, înregistrată, reimpusă și ridicată numai de nod (migrația `0009`); conexiunile noi în izolare oprite și raportate (`NetRefused`); 3 pași noi în harness |
| Extensie: EDR-lite faza 2 — procese, reguli pe procese, răspuns (tot politica v5) | DONE | senzor `/proc` fără privilegii, perimetru de laborator (marcaj + director de laborator), `exec_from_writable` (T1204.002 / T1091), `shell_from_document` (T1059.004), `persistence` (T1546.004, T1547.013, T1543.002, T1053.003) într-un home de laborator, ransomware atribuit și oprit la jumătate; SIGKILL local prin `pidfd` cu reverificare, `KillProcess` / `RemovePersistence` ordonate de nod (migrația `0008`); 4 pași noi în harness, unul actualizat |
| Revizie EDR-lite (fazele 1–3) | DONE | 15 constatări ale unei revizii de cod corectate: izolarea nu mai poate rămâne blocată (heartbeat cu evenimentul izolării, adoptare și aliniere pe nod), persistența găsită la pornire raportată, oprire numai cu atribuire sigură, garda fail-closed fără director de laborator, arborele verificat de la rădăcină, ordinele nodului numai pentru procese semnalate pentru acel eveniment, munca grea în afara lacătului; fără migrații noi |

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
- **EDR-lite, faza 1: ransomware, T1486 (politica v5, migrația `0007`, 2026-12-06).** Numele e intenționat modest: reguli de laborator mapate pe MITRE ATT&CK peste monitorizarea fișierelor, fără root, fără drivere, eBPF, auditd sau fanotify.
  - **Detecția** (`endpoint-agent/src/behavior.rs`): fereastră glisantă de 10 s peste schimbările văzute de scanări (watcher + debounce 0,5 s; detecția vine la sub o secundă după val, iar un val mai lung se adună din mai multe scanări). `malicious` = cel puțin 3 fișiere existente rescrise, redenumite sau șterse + cel puțin 2 fișiere scrise cu dovezi de criptare (entropie > 7,2 biți/octet pe ≥ 512 octeți, fără semnătură de format comprimat, sau o extensie tipică `.locked`, `.enc`…); nota de răscumpărare e dovadă în plus. `suspicious` = dovezi parțiale. Gărzi: fișierele noi singure, editările obișnuite, arhivele (după semnătură), ștergerile în masă și fișierele create și șterse în fereastră nu declanșează regula.
  - **Analiza per fișier** are o verificare nouă, `content.entropy` (`suspicious`, fără tehnică ATT&CK), și regula YARA `Ransom_Note` (`suspicious`, T1486).
  - **Răspunsul local**, raportat: copiile criptate și nota ajung în seiful agentului (semantica existentă de izolare); agentul refuză snapshot-urile cât durează valul; nu repară singur fișierele aprobate; procesul nu e atribuit („process attribution: not available in Phase 1”).
  - **Nodul:** `behavior_<regulă>` + `quarantined` (sau `suspicious`). Analizele și integritatea fișierelor numite de un incident comportamental malițios deschis se înregistrează sub el: proba produce **un singur incident**. Un fișier numit de o detecție nu intră niciodată automat în baseline (gardă nouă în `auto_approve`, auditată). `lab repair` funcționează fără schimbări: restaurare (originalele înapoi, copiile și nota șterse dacă au rămas), sesiune nouă, remediere, reintegrare.
  - **Contractul pentru fazele 2–3:** `EventKind::Behavior { rule_id, title, mitre, verdict, evidence, paths, process: Option<ProcessRef>, response }`, construit numai prin `BehaviorDraft::into_event` (texte ≤ 512 octeți trunchiate pe limită de caracter, liste limitate, eveniment ≤ 32 KiB, deci nu poate bloca coada); `ProcessRef { pid, start_time, exe, exe_sha256, cmdline, ppid }`; urma `ScanTrace { cause: behavior, behavior: BehaviorTrace { …, burst } }`.
  - **Proba** `securityctl lab behavior --agent aN --sample ransomware`: proces copil separat (`cybertecka-lab-sample`), `CYBERTECKA_ENDPOINT=aN`, directorul curent în `.demo/agents/aN/`, mediul părintelui eliminat; lucrează numai prin `SafeDir` în directorul monitorizat (un symlink o oprește înainte de orice schimbare); copii AES-256-GCM cu cheie aleatoare nescrisă nicăieri, `.locked` 0644, notă cu contact `.invalid`; fără rețea.
  - **Consola:** „Simulate → Behavior → Ransomware”; „Change analysis” redă valul → entropia → extensiile și nota → regula → răspunsul local → raportul → decizia nodului; History și raportul HTML arată aceiași pași, dovezile și răspunsul.
  - **Limite:** laboratorul rulează trei endpoint-uri pe aceeași mașină, deci fiecare agent ia în calcul numai directorul lui monitorizat (o implementare reală ar urmări toată gazda); procesul nu e atribuit; fișierele sub 512 octeți nu sunt judecate după entropie (proba adaugă, ca multe familii reale, o „cheie împachetată” de 512 octeți); o semnătură de format poate fi imitată; o criptare legitimă în loc a mai multor fișiere arată ca ransomware; un val ale cărui fișiere depășesc lista de 64 de căi deschide și incidentele obișnuite pentru restul.
- **EDR-lite, faza 2: procese, reguli pe procese, răspuns (tot politica v5, migrația `0008`, 2026-12-06).**
  - **Senzorul** (`endpoint-agent/src/procmon.rs`): fără privilegii, citește `/proc` la 400 ms: pid, ppid, `start_time` (câmpul 22 din `/proc/<pid>/stat`), `exe`, linia de comandă trunchiată, directorul curent, uid, SHA-256 al executabilului (cache după dispozitiv/inode/dimensiune/mtime; peste 8 MiB în fundal, peste 128 MiB deloc). O scanare FIM cu schimbări cere întâi o eșantionare: execuția unui fișier abia scris se raportează înaintea analizei lui.
  - **Perimetrul de laborator:** numai procesele aceluiași utilizator cu exact `CYBERTECKA_ENDPOINT=<agent>` în `environ` **și** cu directorul curent în `.demo/agents/<agent>` (cerința a doua a apărut la testare: harness-ul `.demo-test` are tot endpoint-uri `a1`–`a3` pe aceeași mașină, deci marcajul singur era ambiguu), plus descendenții lor. Testat: shell-ul utilizatorului, browserul, proba altui endpoint și un proces marcat în afara directorului de laborator nu intră (unit și pas e2e).
  - **Regulile:** `exec_from_writable` (directorul monitorizat: `malicious` dacă fișierul a fost semnalat de analiza per fișier sau a apărut în ultimele 10 minute, altfel `suspicious`; de pe stick: T1091, `malicious` dacă stick-ul e semnalat sau nu mai e în inventar), `shell_from_document` (`malicious`: un vizualizator nu are nevoie de shell; vizualizatorul rămâne, semnalat ca părinte), `persistence` (numai în `.demo/agents/<agent>/home/`, niciodată `~` real; `suspicious`, `malicious` numai dacă intrarea pornește ceva din directoare scriptibile/temporare sau dacă scriitorul e deja `malicious`), `ransomware` atribuit procesului care ține deschis directorul monitorizat (pragul scade la 2 fișiere cu atribuire sigură).
  - **Răspunsul:** `malicious` → SIGKILL imediat procesului și descendenților marcați, raportat în `response` și în urmă. Garda: `pidfd_open`, apoi același uid real și efectiv, marcajul și directorul de laborator pe procesul însuși, `start_time` neschimbat, niciodată PID 1, agentul sau părintele lui, apoi `pidfd_send_signal` (fără cursă cu reutilizarea PID-ului). `suspicious` → nimic oprit, procesul semnalat. Nodul: `KillProcess { pid, start_time, event_id }` numai pentru un proces numit de o detecție a dispozitivului, `RemovePersistence { event_id, paths }` cu căile din detecțiile `persistence`; ambele prin cadrul de comenzi existent, auditate. Heartbeat-ul raportează procesele semnalate în viață și artefactele rămase; reintegrarea le cere pe zero. `lab repair` are doi pași noi (`stop`, `persistence`).
  - **Un atac, un incident, și la un val lent:** proba de ransomware, încetinită la un fișier la 1,2 s ca să poată fi oprită la jumătate, era văzută în două scanări; prima deschidea `suspicious_file` și `unapproved_change` înaintea detecției. Nodul închide acum incidentele de fișier din ultimele 30 s ale căror fișiere sunt toate numite de detecția `malicious` („folded into the behavior_… incident”, audit `incidents_folded`).
  - **Probele** (`securityctl lab behavior --sample dropper|doc_macro|persistence|ransomware`): inerte, doar `sleep`, `sh -c 'sleep N; true'` și fișiere text în directoarele de laborator; fiecare proces iese singur după cel mult 300 s; gărzile copilului (director curent `.../agents/<endpoint>`, `--dir monitored`) rămân, persistența scrie numai în `./home`.
  - **Rezultate pe laboratorul obișnuit:** dropper → payload-ul (`sh` + `sleep`) oprit la 0,2 s după pornire, un singur incident `behavior_exec_from_writable`; doc_macro → shell-ul oprit, `invoice-viewer` oprit apoi de `lab repair` prin `KillProcess` (audit `process_killed`); persistence → `suspicious`, scriitorul atribuit prin descriptorul deschis în home, artefactele mutate în seif, `.bashrc` restaurat; ransomware → oprit după 2 fișiere („killed with SIGKILL after 2 steps”), restul fișierelor neatinse, un singur incident deschis. După fiecare: `lab repair` → `trusted`, HTTP 200.
  - **Consola:** segmentul „Processes” în Integrity (arborele proceselor din perimetru, procesele semnalate și oprite, artefactele de persistență, rândurile Simulate), pașii de redare (proces văzut → linie → executabil și locul lui → verificările regulii → verdict + MITRE → răspuns local → raport → decizia nodului), History și exportul HTML cu aceiași pași, etichete noi în flux.
  - **Limite:** un singur utilizator OS și numai procese marcate (laborator); fără senzor de kernel, deci eșantionarea poate rata procesele care trăiesc sub 400 ms și nu vede cine a scris un fișier (scriitorul persistenței e dedus din descriptorii deschiși sau, mai slab, din procesele active atunci, spus ca atare); `environ` e mediul de la `exec`; numele vizualizatorului vine din `argv[0]`; oprirea e SIGKILL, fără izolarea rețelei (faza 3).
- **EDR-lite, faza 3: rețea, C2, beaconing, izolarea gazdei (tot politica v5, migrația `0009`, 2026-12-06).**
  - **Senzorul** (`endpoint-agent/src/netmon.rs`): fără privilegii, la 200 ms citește `/proc/net/tcp`, `tcp6`, `udp`, `udp6` și atribuie socket-urile după inode (`/proc/<pid>/fd` → `socket:[N]`) numai proceselor din perimetrul fazei 2, cu `start_time` reverificat; nimic altceva nu intră în tabelă. Direcția (`outbound`/`inbound`/`listen`) din socket-urile în ascultare; pe destinație, numărul de conexiuni distincte (inode-uri) și prima observare a fiecăreia. Tabela `processes` arată conexiunile și destinațiile pe proces, izolarea și senzorul (lista de threat intel).
  - **Regulile:** `c2_connection` (destinație din `config/demo/threat-intel.json`, potrivire canonică pe `ip:port` sau `ip`; MITRE din intrare — `T1071.001`, pentru că beacon-ul laboratorului chiar trimite HTTP — plus `T1571` observat de agent pentru un port care nu e de serviciu cunoscut; agentul nu vede conținutul, spus în dovezi) → `malicious`; `beaconing` (≥ 4 conexiuni în 120 s, media 0,5–300 s, jitter ≤ 25%, cu rezoluția de 200 ms a eșantionării) → `suspicious`, `T1071`, `malicious` numai dacă destinația e și IOC; `T1029` nu e revendicat.
  - **Răspunsul și izolarea:** la `malicious`, agentul angajează izolarea (persistată în SQLite, raportată în heartbeat ca `net_isolated`), apoi oprește procesul prin garda fazei 2. În izolare, o conexiune ieșită nouă a unui proces din perimetru către altceva decât nodurile duce la oprirea procesului și la evenimentul `NetRefused` (urmă `cause = net_refused`). Nodul înregistrează izolarea (`devices.net_isolation_*`), o reimpune (`NetIsolate`) dacă agentul nu o raportează, o ridică numai el (`NetRelease`), numai după remedierea incidentului care a declanșat-o; reintegrarea și promovarea automată la `trusted` o cer ridicată; resursa protejată adaugă motivul `network isolated`. `lab repair` are pasul „isolation”, `lab reset` o șterge pe agent și pe nod.
  - **Probele** `c2_beacon` (server de laborator pe `127.0.0.66:47444`, beacon HTTP la 1 s) și `beaconing` (`127.0.0.67:47445`, adresă nelistată): numai loopback, text fix, `Host: c2.lab.invalid` nerezolvat; fiecare proces iese singur în cel mult 30 s (serverul după 5 s fără conexiuni). Legarea pe `127.0.0.66` merge fără privilegii (verificat).
  - **Rezultate pe laboratorul obișnuit** (a1): `c2_beacon` → beacon-ul oprit la 1,1 s, izolare angajată, un incident `behavior_c2_connection`, MITRE `T1071.001, T1571`; `beaconing` în izolare → beacon-ul oprit la prima conexiune, `NetRefused`, niciun incident nou; `lab net-release` refuzat („the incident that engaged the network isolation is still open”); `lab repair` → restore, sesiune nouă, remediere, izolare ridicată, `trusted`, HTTP 200. `beaconing` pe endpoint `trusted` → intervale 995/1004/994 ms, jitter 0,5%, `suspicious`, fără oprire; `lab repair` → `stop` (ordinul nodului), `trusted`, HTTP 200.
  - **Consola:** în „Processes”, conexiunile pe proces (destinație, număr, interval, eticheta IOC; refuzate și IOC evidențiate), bannerul „Network isolated” cu „Try a connection”, rândul „Network” în Simulate; redarea: conexiunile → intervalele (beaconing) → threat intel → verdict + MITRE → oprire → izolare → raport → decizia nodului, plus redarea scurtă a unei conexiuni refuzate; History și HTML cu aceiași pași; în „Incident response” etapa numai de citit „Network isolated → Network isolation lifted”; pe hartă, cardul endpoint-ului spune „network isolated”.
  - **Limite:** izolarea e o simulare fără root: procesul apucă să deschidă conexiunea (un firewall real ar bloca înainte de handshake), iar procesele nemarcate (alte programe ale utilizatorului) nu sunt afectate; eșantionarea la 200 ms poate rata o conexiune mai scurtă (un senzor real folosește eBPF `connect()` sau ETW), iar momentul unei conexiuni are rezoluția eșantionării; agentul vede adrese și porturi, niciodată conținutul; un socket moștenit se atribuie celui mai tânăr proces care îl ține; după ce părintele unei probe iese, linia beacon-ului se pierde (procesul e reparentat); lista de threat intel e locală și statică.
  - **Test reparat:** `procmon::tests::real_kill_only_hits_the_marked_child_with_the_right_start_time` (faza 2) era instabil sub încărcare: după `exec`, `comm` devine `sleep` puțin înaintea mediului procesului, deci garda putea citi un `environ` gol („no marker”). Testul așteaptă acum și mediul; garda e neschimbată (un proces tânăr e reverificat la fiecare eșantionare).
- **Revizie EDR-lite (2026-12-06).** O revizie de cod a stratului EDR-lite a găsit 15 probleme; toate au fost verificate în cod și corectate (niciuna sărită). Fără migrații noi, fără schimbări în `cryptography/`.
  1. **Izolarea nu mai poate rămâne blocată.** Înainte, agentul angaja izolarea înainte să construiască evenimentul; dacă `into_event` eșua (o intrare de threat intel cu > 7 tehnici) sau coada îl pierdea, nodul nu afla niciodată, iar agentul și nodul puteau ține evenimente diferite (nodul păstrează prima detecție, `NetIsolate` lăsa izolarea agentului neschimbată, `NetRelease` cerea același eveniment): ridicarea spunea „no network isolation”, reintegrarea rămânea blocată. Acum: lista de threat intel are cel mult 6 tehnici distincte per intrare (verificat la încărcare; `c2_mitre`/`beacon_mitre` limitează și ele); agentul pune detecția în coadă, apoi aplică izolarea (oricum, fail-closed); heartbeat-ul raportează `net_isolation { event_id, since, rule_id }` și citește izolarea înaintea cozii; nodul adoptă o izolare raportată pe care nu o are (numai cu coada agentului goală și dacă nu a ridicat-o deja; audit `net_isolation_adopted`) și o ridică în aceleași condiții; dacă agentul o leagă de alt eveniment, nodul îi trimite `NetIsolate` cu al lui, iar agentul o leagă de evenimentul nodului (rămâne în vigoare). `net_release` refuză cu motivul spus o izolare raportată și încă neadoptată; `lab repair` reia cererea cel mult 20 s. Teste: `policy` (adoptare, aliniere), `edr` (decizia `NetIsolate`, evenimentele de rețea cu cea mai mare intrare), `netmon` (limita tehnicilor), DB `network_isolation_desync_is_adopted_or_realigned_by_the_node`.
  2. **Persistența găsită la pornire.** `pending_count` număra fișierele de pornire nemodificate de un eveniment (inventarul sau o pauză), deci `lab repair` ordona `RemovePersistence`, iar nodul refuza („no persistence artifacts reported”) și reintegrarea rămânea blocată. Acum inventarul raportează un loc de pornire diferit de starea inițială ca artefact „găsit la pornire”, fără scriitor, iar contorul numără numai artefacte raportate sau pe cale să fie; după reset nu se raportează nimic. Test: `startup_files_found_at_inventory_are_reported_but_a_reset_home_is_not`.
  3. **Toast-ul consolei** spunea „0 files encrypted” când agentul oprea proba (`securityctl` întoarce atunci `{ progress, stopped }`). Acum: „killed by the agent (SIGKILL) after N files encrypted, before the ransom note”; fixture-ul testului are formele reale (terminată și oprită).
  4. **O ștergere de persistență eșuată** apărea ca reușită în flux și în raportul HTML: acum `outcome = failed` dă „Persistence removal failed” cu detaliul agentului.
  5. **`kill_tree`** adăuga descendenții înainte să verifice rădăcina (cu PID reutilizat putea opri copiii marcați ai altui proces de laborator). Acum rădăcina se verifică întâi; descendenții se iau numai legați prin `ppid`/`start_time` citite atunci de un părinte verificat. Test: `the_root_is_verified_before_any_descendant_is_walked`.
  6. **Ransomware:** atribuirea e sigură numai cu exact un proces care ține directorul deschis; cu mai mulți e „ambiguous” (fără prag scăzut, fără oprire). Test: `only_a_single_holder_is_a_strong_attribution`.
  7. **Persistența** oprea și un scriitor dedus numai din timp; acum oprește numai cu atribuire sigură, altfel semnalează și spune de ce. Test: `persistence_kills_only_a_writer_attributed_with_certainty`.
  8. **Fail-closed fără director de laborator:** fără el, marcajul singur ajungea pentru oprire. Acum `marked_by` refuză (`NoLabDir`), senzorul nu ia nimic în perimetru, agentul scrie o eroare, iar tabela `processes` (și consola) o arată. Test: `without_a_confirmed_lab_dir_nothing_is_marked_or_signalled`.
  9. **`ensure_home`** făcea `create_dir_all` + `set_permissions` pe o cale care putea fi symlink. Acum `symlink_metadata` întâi, `mkdir` numai pentru home, `fchmod` prin descriptorul `O_NOFOLLOW`; un home symlink se refuză fără să atingă ținta. Test: `a_symlinked_lab_home_is_refused_before_anything_is_touched`.
  10. **`KillProcess` pe agent** ignora `event_id`: acum agentul oprește numai un proces pe care l-a semnalat pentru acel eveniment (un proces deja ieșit e `Ok`). Test: `lineage_is_capped_like_the_event_and_orders_need_the_event_flag`.
  11. **Linia:** agentul semnala până la 8 strămoși, evenimentul păstra 4, deci nodul refuza oprirea strămoșilor 5–8 și repararea se oprea. Acum `ancestors` dă cei mai apropiați 4 (aceiași în eveniment și în semnalare, și pentru persistență), iar `lab repair` nu se mai oprește la un ordin refuzat pentru un proces deja ieșit.
  12. **`exec` după prima vedere:** un proces se descrie din nou când `/proc/<pid>/exe` sau linia de comandă se schimbă, iar regulile de execuție rulează pe programul real (o regulă, o detecție per proces).
  13. **Inundația în izolare:** cel mult un `NetRefused` per proces și destinație la 60 s (restul numărate); textele spun „connection during isolation … killed after connecting”, nu „refused”. Test: extins `isolation_turns_any_new_non_node_connection_into_a_violation`.
  14. **Munca blocantă pe runtime:** hash-urile executabilelor (≤ 8 MiB) și analiza fișierului rulat (YARA) se fac pe `spawn_blocking`, fără lacătul senzorului, între eșantionare și reguli.
  15. **Mărunte:** proba de ransomware criptează cel mult 16 fișiere (verificat la compilare că termină înaintea limitei de 30 s); `net_release` cere și zero procese semnalate în viață; textele consolei (raportul HTML, limitele din panoul System, Simulate → Processes, ghidul) spun acum izolarea simulată, probele inerte numai pe loopback și limitele atribuirii.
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
| `./scripts/test-mvp.sh` (Docker, după EDR-lite faza 1: ransomware, politica v5) | 0 | **35/35 pași PASS**; teste fără DB: 177 passed, 0 failed, 12 ignored; teste DB: 12 passed |
| consola (`frontend/`): `npm run typecheck`, `npx vitest run` | 0 | tsc fără erori; **73 passed** (6 fișiere) |
| `AHPQ_CONTAINER_RUNTIME=docker ./scripts/test-mvp.sh` (după EDR-lite faza 2: procese, reguli pe procese, răspuns) | 0 | **39/39 pași PASS** (4 pași noi, ransomware actualizat); teste fără DB: **195 passed, 0 failed, 13 ignored**; teste DB: **13 passed** |
| `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings` (faza 2) | 0 | ok |
| consola (`frontend/`) după faza 2: `npm run typecheck`, `npx vitest run`, `vite build` | 0 | tsc fără erori; **83 passed** (6 fișiere); build ok |
| `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings` (faza 3) | 0 | ok |
| `cargo test --workspace --locked` (faza 3, fără DB) | 0 | **211 passed, 0 failed, 14 ignored** (testele DB) |
| `./scripts/test-mvp.sh` (Docker, după EDR-lite faza 3: rețea, C2, beaconing, izolare) | 0 | **42/42 pași PASS** (3 pași noi); teste fără DB: 211 passed, 0 failed, 14 ignored; teste DB: **14 passed** (unul nou: izolarea de rețea) |
| consola (`frontend/`) după faza 3: `npm run typecheck`, `npx vitest run`, `vite build` | 0 | tsc fără erori; **92 passed** (6 fișiere); build ok |
| laboratorul obișnuit după faza 3: migrația `0009` aplicată la repornirea nodurilor; `c2_beacon`, `beaconing` în izolare, `lab net-release` (refuzat), `lab repair`, `beaconing` → `lab repair` | 0 | a1 `trusted`, HTTP 200; nicio probă rămasă (`pgrep`, `ss -ltn` pe 4744x goale) |
| revizia EDR-lite: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings` | 0 | ok |
| revizia EDR-lite: `cargo test --workspace --locked` (fără DB) | 0 | **220 passed, 0 failed, 15 ignored** (9 teste noi fără DB; testele DB) |
| revizia EDR-lite: `AHPQ_CONTAINER_RUNTIME=docker ./scripts/test-mvp.sh` (a treia rulare) | 0 | **42/42 pași PASS**; teste DB: **15 passed** (unul nou: desincronizarea izolării). Prima rulare: toți pașii e2e PASS, testul DB nou picase pe o aserțiune greșită a testului (blocajele se listează numai pentru un dispozitiv blocat), corectată; a doua: 41/42, pasul USB „known device with changed content” instabil din cauza fixture-ului (vezi Limite) |
| revizia EDR-lite, consola (`frontend/`): `npm run typecheck`, `npx vitest run` | 0 | tsc fără erori; **93 passed** (6 fișiere) |
| revizia EDR-lite, laboratorul obișnuit: noduri și agenți reporniți pe binarele noi (fără `demo-down`, `.demo/` păstrat); migrațiile 1–9 aplicate (`_sqlx_migrations`) | 0 | a1 `trusted`, online; a2, a3 `pending`, în standby (ca înainte); tabela `processes` fără eroare; nicio probă rămasă (`pgrep`, `ss -ltn` pe 4744x goale) |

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
- EDR-lite (fazele 1–3) e o euristică peste FIM, `/proc` și `/proc/net`, nu un senzor de kernel: numai procesele marcate ale fiecărui endpoint, în directorul lui de laborator (trei endpoint-uri pe aceeași mașină, plus harness-ul); eșantionarea la 400 ms (procese) și 200 ms (rețea) poate rata procesele și conexiunile foarte scurte; scriitorul unui fișier nu e cunoscut direct (doar dedus din descriptori deschiși sau din timp); fără judecata entropiei sub 512 octeți; izolarea de rețea e simulată (procesele de laborator sunt oprite după ce deschid conexiunea; firewall-ul sistemului nu se atinge), iar conținutul conexiunilor nu se vede. Din revizie: oprirea cere atribuire sigură (un singur proces cu descriptor deschis); o atribuire ambiguă sau dedusă din timp doar semnalează. Un artefact de persistență găsit la pornire se raportează din nou după o repornire a agentului (agentul nu ține minte ce a raportat înainte), deci poate deschide încă o detecție `persistence`.
- Harness, instabilitate preexistentă (nu ține de EDR-lite), **corectată**: fișierele stick-ului `company_stick` conțineau un timestamp cu rezoluție de o secundă (`securityctl/src/samples.rs`, `stamp()`), deci două reconectări „same” care cădeau de o parte și de alta a unei secunde dădeau rădăcini diferite, iar pasul „USB known device with changed content” vedea `fast_path: false` (o dată în trei rulări). Stick-ul companiei folosește acum un moment fix (`sticks.rs`, `COMPANY_STAMP`, prin `samples::notes_at`/`report_at`); probele de fișiere păstrează timestamp-ul curent, ca fiecare injectare să fie o schimbare nouă. Test: `sticks::tests::company_stick_content_is_the_same_on_every_connect`.

## Pașii următori

1. Testul USB cu un dispozitiv fizic (manual, pe hardware real).
2. Opțional: scanarea ClamAV (după instalarea `clamscan`), enrollment cu CSR generat pe endpoint, loguri JSON pentru un SIEM, CI care rulează `scripts/test-mvp.sh`.
