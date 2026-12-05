# AHPQ v2 — Specificație experimentală de implementare în Rust

**Adaptive Hybrid Post-Quantum Protocol, profil `AHPQ2-LAB-2`, revizia 2, 5 decembrie 2026.**

Acest document este contractul de implementare pentru un prototip între două noduri, Alice și Bob. Definește matematica, reprezentarea în octeți, derivarea cheilor și tranzițiile de stare. Poate fi dat unui agent de programare pentru realizarea unui proiect Rust. Nu reprezintă o demonstrație de securitate, o certificare sau o implementare deja verificată.

**AHPQ v2 este experimental.** Parametrii LWE proprii, construcția FO și combinarea hibridă necesită analiză criptografică independentă. Dimensiunea 640 nu face construcția echivalentă cu FrodoKEM. Nu revendicați „IND-CCA2 demonstrat”, „256 biți de securitate”, „anti-AI” sau „rezistent cuantic certificat”. Profilul de aici rulează obligatoriu în interiorul unui canal TLS 1.3 cu autentificare mutuală, între aceleași două noduri.

Termenii **TREBUIE**, **INTERZIS** și **POATE** sunt cerințe ale acestui profil. Schimbarea oricărui octet normativ, algoritm, parametru sau regulă de tranziție cere un alt identificator de suită și vectori noi.

Această revizie înlocuiește profilul `AHPQ2-LAB-1`, suite=1, din README-ul inițial. Versiunea protocolului rămâne v2, dar profilul de implementare devine **suite=2**: cheile MAC de control provin acum dintr-un exporter TLS dedicat, separat de valoarea publică de legare la conexiune. Sunt precizate și tranzițiile cu ratchet în zbor, tratarea record-urilor respinse, timeout-urile și epuizarea generațiilor. Nu există negociere sau fallback la suite=1. Aceasta este o specificație pentru un prototip de cercetare, nu o validare criptografică a construcției proprii.

## 1. Surse și proveniența deciziilor

Au fost consultate conversația „Înțelege tema cybersecurity” (`6b12dc8f-40b0-83ea-b236-0f9ace9a53bb`), codul Rust atașat `Pasted text(20261204-225645).txt` și PDF-ul `Protocolul de Criptare Hibrid Post-Cuantic.pdf`, 5 pagini, datat 4 decembrie 2026. Codul este un demonstrator local, nu un protocol de rețea complet.

Identificatori SHA-256 ai atașamentelor consultate:

```text
Rust: 284cfbe2cb10d4cae3a20dfa99d675c4e3133305e6a78cf30800fa900a4d52b1
PDF:  25871c41df00290e21156a8fdae61f03877a9daca199d9eb20b9462bfa3888c0
```

În caz de conflict, acest profil implementează **revizuirea v2 discutată ulterior**, nu comportamentul inițial din atașamente.

| Componentă | Proveniență și decizie |
|---|---|
| LWE nestructurat, q=32768, 640×640, bloc secret 16×16, CBD12 | Păstrate din cod/PDF, experimental |
| Recriptare deterministă FO, secret z de respingere | Păstrate din cod/PDF; fără a prelua revendicarea lor de securitate |
| SHAKE256, SHA3-256/512, X25519, AES-256-GCM | Păstrate |
| A publică, seed proaspăt de 32 octeți la fiecare epocă | Stabilit în conversația v2 |
| HKDF-SHA-384 în loc de scrypt pentru secrete aleatoare | Stabilit în conversația v2 |
| Chei/IV-uri direcționale; nonce din IV și secvență | Stabilit în conversația v2 |
| Ratchet simetric separat de Full Hybrid Rekey | Stabilit în conversația v2 |
| Matrix Ruin = retragere controlată după confirmare | Stabilit în conversația v2 |
| 5 s ratchet, 60 s rekey | Exemple din conversație; valori de laborator, nu limite demonstrate |
| D1: transport TLS mutual, flux ordonat unic, fără UDP și fără reluarea sesiunii AHPQ | Alegere nouă precisă pentru MVP |
| D2: codec binar, identificatori, limite, mesaje și tranziție în 6 mesaje | Decizii noi ale acestui document |
| D3: FO leagă hash-ul cheii publice de `seed_A || B`, nu doar de B | Modificare nouă față de cod, explicită și incompatibilă cu el |
| D4: doi exporteri TLS dedicați și separați: binding public și secret pentru MAC-ul controlului; transcript canonic | Decizie de implementare, corectată în revizia 2; nu se folosește channel binding-ul standard drept secret |
| D5: suspendarea aplicației la orice rekey; timeout ⇒ închidere, fără rollback | Simplificare nouă față de posibilitatea continuării traficului vechi discutată conceptual |
| D6: ratchet unidirecțional cu barieră în flux, fără ACK separat | Decizie nouă, valabilă numai pentru fluxul ordonat ales |
| D7: padding negociat 0/512, limite de laborator și interdicția persistenței secretelor | Decizii noi pentru implementare |
| D8: maximum 32 record-uri respinse pe conexiune și termen de 10 s pentru recuperarea RX; la epuizarea TX generation Bob închide, Alice inițiază rekey | Reguli noi care închid cazurile de margine fără a adăuga mesaje de control |

Aceste alegeri nu trebuie prezentate ca fiind toate stabilite anterior de utilizator. Cele 14 etape de mai jos păstrează traseul pedagogic final; unele operații sunt grupate în aceleași mesaje pe rețea.

| Pas din discuție | Operația păstrată în acest profil |
|---:|---|
| 1 | Autentificarea perechii și pregătirea sesiunii |
| 2 | Seed public proaspăt pentru epocă |
| 3 | Generarea deterministă a matricei A prin SHAKE256 |
| 4 | Alice: B = AS + E mod q |
| 5 | Bob: încapsularea lui μ în U și V |
| 6 | Alice: W = V − US mod q și decodarea lui μ′ |
| 7 | Recriptare FO, respingere implicită și derivarea K_LWE |
| 8 | Schimb X25519 efemer independent |
| 9 | Combinare prin HKDF-SHA-384 și confirmarea cheilor |
| 10 | Mesaje AES-256-GCM, nonce-uri unice, AAD și anti-replay |
| 11 | Symmetric Ratchet, fără entropie secretă nouă |
| 12 | Full Hybrid Rekey cu secrete independente și sincronizare |
| 13 | Matrix Ruin v2: retragerea epocii vechi și ștergerea secretelor |
| 14 | Continuarea comunicării și repetarea ciclului |

În conversație, autentificarea și sincronizarea rămăseseră de definit riguros. mTLS și regulile D1–D8 sunt completările explicite ale profilului de laborator, nu proprietăți care decurg automat din ecuațiile LWE. Pauza de aplicație și închiderea la eșecul rekey-ului aleg una dintre politicile posibile, fără revenirea la epoca veche.

## 2. Scop, autentificare și ipoteze

Alice este clientul TLS și singurul inițiator al epocilor complete. Bob este serverul TLS. Ambele noduri verifică lanțul sau pin-ul certificatului și autorizează explicit identitatea pereche. Un certificat valid pentru alt nod nu este suficient. Nu există TOFU implicit, certificat acceptat automat sau opțiune „skip verify”. TLS trebuie să se termine chiar în cele două procese AHPQ; un proxy care termină TLS devine un participant de încredere și schimbă modelul.

TLS 1.3 este protecția standard de bază; AHPQ este stratul de cercetare din interior. Se dezactivează early data/0-RTT. Profilul cere un handshake TLS nou cu autentificare mutuală pentru fiecare conexiune, fără resumption. Nu presupuneți că orice TLS 1.3 este post-cuantic: aceasta depinde de schimbul și autentificarea efectiv negociate. Alegerea unui grup TLS hibrid disponibil trebuie verificată separat în biblioteca de transport; nu înlocuiți componenta LWE proprie în tăcere cu o altă schemă.

Atacatorul poate observa, întârzia, elimina și încerca să modifice traficul; poate obține secrete AHPQ dintr-o epocă trecută. Modelul de recuperare presupune că nu mai controlează memoria nodurilor și că autentificarea TLS și secretele sale sunt intacte sau au fost restabilite independent. Compromiterea TLS, identității sau procesului nu se repară printr-un rekey AHPQ pe aceeași conexiune.

La incident cunoscut: suspendați aplicația, închideți conexiunea, eliminați starea volatilă, remediați compromiterea și reautentificați pe un TLS nou. Noua conexiune primește alt `session_id` și pornește cu epoch 0. Acest profil nu oferă un canal de recuperare miraculos în interiorul unui transport compromis.

## 3. Parametri și convenții exacte

| Parametru | Valoare normativă |
|---|---:|
| magic | octeții ASCII `AHP2` |
| version | u16 = 2 |
| suite | u16 = 2, nume `AHPQ2-LAB-2` |
| n = m | 640 |
| k | 16 |
| q, mask | 32768 = 2^15, 0x7fff |
| eta CBD | 12, varianță 6, σ=√6 |
| seed_A, seed_S, seed_E, z, μ | fiecare 32 octeți |
| secret LWE / rezultat X25519 | fiecare 32 octeți |
| hash transcript / PRK / traffic secret / Finished | fiecare 48 octeți |
| AES key / IV / tag GCM | 32 / 12 / 16 octeți |
| session_id / transaction_id | 32 / 16 octeți aleatori |
| epoch / seq / generation | u64 / u64 / u32 |
| application payload maxim | 16384 octeți |
| corp plaintext maxim cu padding | 16896 octeți |
| frame exterior maxim | 65536 octeți după prefixul de lungime |
| timeout tranzacție AHPQ | 10 s monotone: Alice de la enqueue INIT; Bob de la acceptarea INIT autentic |
| timeout mTLS / așteptare INIT inițial / pregătire locală INIT | fiecare maximum 10 s, separat, fără prelungire la date invalide |
| timeout frame incomplet / recuperare RX după un record respins | fiecare maximum 10 s, fără prelungire prin alte fragmente/record-uri respinse |

Toate contoarele și lungimile de protocol sunt **big-endian**, fără semn. Toți coeficienții matricelor sunt **u16 little-endian**, în ordinea liniilor (`row-major`), canonici în [0,32767]. Un coeficient cu bitul 15 setat este respins la parsare, nu normalizat. Excepția little-endian pentru matrice reproduce codul sursă. Cheile X25519 au reprezentarea de 32 octeți din RFC 7748, fără conversie la întregi de protocol.

`||` înseamnă concatenare de octeți. Șirurile dintre ghilimele sunt ASCII exact, fără NUL implicit și fără newline. `BE32(x)`, `BE64(x)` și `BE16(x)` au lățimea indicată. `LP(x) = BE32(len(x)) || x`. Hash-urile sunt asupra octeților, niciodată asupra hexului afișat sau a JSON-ului. Nu folosiți serializarea implicită a structurilor Rust, `usize` pe rețea, `bincode` implicit sau JSON pentru transcript.

Aleatorietatea provine din CSPRNG-ul sistemului de operare; orice eroare oprește operația. Seed-uri, chei private și μ se generează independent. Nu folosiți timestamp, nume de nod, identificator de epocă sau cheia veche ca substitut al entropiei proaspete. RNG determinist este permis doar în teste.

## 4. Etapele 1–3: autentificare, seed și matricea publică

**1.** Finalizați TLS mutual și verificarea autorizării. Definiți `id_A` și `id_B` ca SHA-256 al certificatului leaf în DER, fiecare 32 octeți. Ordinea este întotdeauna Alice, apoi Bob. Certificatul unui nod rămâne același pe durata conexiunii.

**2.** Alice generează `session_id` o singură dată pe conexiune. La fiecare schimb complet generează alt `transaction_id` și alt `seed_A`. În mesajul INIT le asociază cu epoca țintă. Epoca inițială este 0; rekey-ul cere exact `target = current + 1`, fără wrap.

**3.** Ambii reconstruiesc A exact ca în cod:

```text
raw = SHAKE256(seed_A, output_len = 819200)
pentru i = 0..409599:
    A[i] = LE16(raw[2*i : 2*i+2]) & 0x7fff
```

Rezultă A ∈ Z_q^(640×640), 409600 coeficienți, 819200 octeți = 800 KiB. Reducerea este uniformă deoarece q divide 2^16. Nu se adaugă etichetă sau epoch la intrarea SHAKE în această revizie; legarea de sesiune se face în mesajele autentificate și transcript. A și seed-ul sunt publice din perspectiva analizei LWE, chiar dacă TLS le ascunde observatorului extern. Schimbarea sau ștergerea lui A nu anulează ecuațiile deja copiate de atacator.

## 5. Etapele 4–6: LWE, zgomot și recuperarea lui μ

### 5.1. Dimensiuni

| Obiect | Dimensiune | Serializare |
|---|---|---:|
| A | 640×640 | 819200 octeți, nu se transmite |
| S, E, B | 640×16 fiecare | 20480 octeți fiecare |
| S′, E′, U | 16×640 fiecare | 20480 octeți fiecare |
| E″, V, W | 16×16 fiecare | 512 octeți fiecare |
| M, matricea biților lui μ | 16×16 | codificată din 32 octeți |

Se lucrează în inelul Z_q, nu într-un corp finit: q nu este prim. Nu formulați demonstrații bazate pe inversarea arbitrară a matricelor modulo q.

### 5.2. CBD12 exact, compatibil cu samplerul atașat

`Sample(seed, domain, count)` citește `24*count` octeți din `SHAKE256(seed || domain)`. Pentru coeficientul i:

```text
base = 24*i
a = suma pentru j=0..11 a (raw[base+j] & 1)
b = suma pentru j=0..11 a (raw[base+12+j] & 1)
out[i] = (a-b) mod 32768
```

Rezultatul semnat este în [-12,12], cu E[X]=0 și Var[X]=12/2=6. Coeficientul -1 se stochează ca 32767. Se consumă intenționat un octet per bit; este ineficient, dar exact. O optimizare cu împachetarea biților ar schimba vectorii și nu este permisă în această suită.

Etichetele sunt exact `S`, `E`, `Sp`, `Ep`, `Epp`. `S` și `E` folosesc seed-uri independente de 32 octeți; celelalte trei folosesc același `coin_seed`, dar domenii distincte. Ordinea este row-major. Niciun sampler nu folosește respingere sau iterații dependente de valorile secrete.

### 5.3. Etapa 4: KeyGen la Alice

Generați `seed_S`, `seed_E`, `z` independent, apoi:

```text
S = Sample(seed_S, "S", 640*16)
E = Sample(seed_E, "E", 640*16)
B = A*S + E mod q
pk = seed_A || serialize(B)                 # 20512 octeți
sk = { S, z, pk }                          # numai în memorie
```

Alice transmite B și seed-ul prin INIT, nu transmite S/E/z. E și seed-urile de zgomot se șterg după calculul B. S și z se păstrează doar pentru schimbul în curs.

### 5.4. Etapa 5: încapsulare la Bob

Bob alege μ uniform pe 32 octeți. Conversia în M este exact:

```text
i = row*16 + col
M[row,col] = (mu[i/8] >> (7-(i%8))) & 1
```

Primul bit este bitul cel mai semnificativ al primului octet. Derivați `coin_seed` conform etapei FO, apoi:

\[
S'\in\mathbb Z_q^{16\times640},\quad E'\in\mathbb Z_q^{16\times640},\quad E''\in\mathbb Z_q^{16\times16}
\]

\[
U=S'A+E'\pmod q
\]

\[
V=S'B+E''+16384M\pmod q.
\]

`EncryptDet(pk, μ, coin_seed)` folosește exclusiv samplerul definit, fără apeluri RNG ascunse. Ciphertext-ul LWE este `ct = serialize(U) || serialize(V)`, exact 20992 octeți. Acesta este diferit de ciphertext-ul AES al mesajelor aplicației.

### 5.5. Etapa 6: decodare la Alice

Alice folosește S, nu doar informațiile publice:

\[
W=V-US=16384M+(S'E-E'S+E'')\pmod q.
\]

Termenul S′AS se anulează exact. Pentru fiecare w canonic:

```text
bit = (((u32(w)+8192) >> 14) & 1)
```

Echivalent: bitul este 1 pentru `8192 ≤ w < 24576`, altfel 0. Recompuneți μ′ în aceeași ordine MSB-first. La pragurile exacte această regulă definește egalitățile, fără rotunjiri floating point.

Pentru coeficienți independenți de zgomot, varianța unui element rezidual este aproximativ `640*6*6 + 640*6*6 + 6 = 46086`, deci σ≈214,68. Aceasta este o verificare de consistență a modelului, **nu o demonstrație a cozii distribuției, a securității LWE sau a probabilității de eșec**. Nu preluați limita `2^-1050` din PDF ca rezultat validat. Trebuie analizate distribuțiile exacte, dependențele și probabilitatea pe întregul bloc de 256 biți.

### 5.6. Aritmetică Rust

Folosiți dimensiuni verificate și operații fără overflow accidental în debug/release. O referință simplă acumulează produsul scalar în u64 și aplică `& 32767`; pentru 640 termeni canonic reprezentați limita încape în u64. Scăderea folosește operații wrapping și mască. Varianta u16 wrapping din cod este echivalentă modulo 2^15 deoarece 2^15 divide 2^16, dar această proprietate trebuie testată față de referință. Bucle cu limite publice, fără indici derivați din secrete.

## 6. Etapa 7: derivarea Fujisaki–Okamoto (FO) și respingerea implicită

Acesta este un KEM propriu de tip FO, nu implementarea standard FrodoKEM. **D3 schimbă hash-ul `H(B)` din atașament în `H(seed_A || B)`**, legând cheia de matricea publică. Restul formulelor rămân apropiate de cod. Analiza FO trebuie refăcută pentru această construcție concretă.

Încapsularea:

```text
h_pk = SHA3-256(pk)                         # 32 octeți
g = SHA3-512(mu || h_pk)                    # 64 octeți
k_bar = g[0:32]
coin_seed = g[32:64]
ct = EncryptDet(pk, mu, coin_seed)
h_ct = SHA3-256(ct)
K_LWE = SHA3-256(k_bar || h_ct)              # 32 octeți
```

Decapsularea unui ciphertext de lungime și codificare valide:

```text
mu_prime = Decode(V - U*S mod q)
g_prime = SHA3-512(mu_prime || SHA3-256(pk))
re_ct = EncryptDet(pk, mu_prime, g_prime[32:64])
valid = constant_time_equal(ct, re_ct)
good = SHA3-256(g_prime[0:32] || SHA3-256(ct))
bad  = SHA3-256(z || SHA3-256(ct))
K_LWE = constant_time_select(valid, good, bad)
```

Comparați toți cei 20992 octeți și calculați ambele rezultate. Nu utilizați `==`, `memcmp` cu oprire timpurie sau un `if valid` pentru selectarea secretului. API-ul KEM nu expune `valid` apelantului de producție. Nu transmiteți K_LWE, good sau bad pe rețea. O respingere implicită produce local 32 octeți și va conduce la eșecul confirmării cheilor; nu promite lipsa oricărui feedback în întregul protocol.

Lungimea greșită și codificarea necanonică sunt erori publice de parsare, tratate înainte de decapsulare, fără indexare în afara vectorilor și fără panică. Aceste erori nu cer executarea FO. Nu pretindeți că întregul parser sau compilatorul este constant-time doar pentru că selecția folosește `subtle`. Secretele temporare μ/μ′, g, coin_seed, S′, E′, E″ și bufferele de decodare se șterg când nu mai sunt necesare.

## 7. Etapa 8: X25519 efemer

Alice generează `a` și `P_A = X25519(a, basepoint)`; Bob generează independent `b` și `P_B`. Cheile publice au exact 32 octeți. Rezultatul este:

\[
X=X25519(a,P_B)=X25519(b,P_A).
\]

Folosiți biblioteca, inclusiv regulile RFC 7748 de clamping și de decodare a coordonatelor; nu implementați aritmetica curbei. Verificați în timp constant că rezultatul nu este all-zero și abandonați schimbul dacă este. Nu aplicați regula coeficienților LWE cheilor publice X25519. Nu reutilizați perechile efemere între tranzacții sau conexiuni.

`X` este reprezentat pe 256 biți; aceasta nu înseamnă 256 biți de securitate clasică. K_LWE și X nu sunt cheile AES. Secretele private și X se șterg după derivarea materialului necesar, inclusiv pe toate căile de eroare.

## 8. Transport, codec și autentificarea controlului

### 8.1. Flux exterior

Un singur flux TLS ordonat, bidirecțional. Fiecare mesaj AHPQ este:

```text
BE32(frame_len) || class:u8 || payload
frame_len = 1 + len(payload), 1 ≤ frame_len ≤ 65536
class = 0 pentru control; 1 pentru record AES-GCM
```

Citirea gestionează fragmentarea/coalescența TLS; un read nu înseamnă un mesaj. Se verifică lungimea înainte de alocare. EOF în mijlocul unui frame închide sesiunea. Nu există bytes trailing, câmpuri necunoscute sau extensii ignorate în această suită. Reader-ul și writer-ul au câte un proprietar unic; toate scrierile sunt serializate. Nu intercalați bucăți ale două frame-uri.

De la primul octet al unui frame (inclusiv prefixul de lungime), receptorul acordă maximum 10 s pentru primirea întregului frame; fragmentele suplimentare nu repornesc termenul. O conexiune Active fără date nu primește un timeout de frame. Limitați și coada de scriere la maximum 1 MiB de frame-uri AHPQ, inclusiv frame-ul parțial transmis; aplicația primește backpressure, nu o coadă nelimitată. Coada de cereri ale aplicației trebuie și ea bounded și nu rezervă secvențe înaintea serializării. O eroare de transport/queue în timpul unei tranziții închide conexiunea, fără reutilizarea stării TX.

### 8.2. Exporteri dedicați și chei de control — D4 corectat

După terminarea handshake-ului mTLS și autorizarea ambelor identități, utilizați exporter-ul normal TLS 1.3, niciodată early exporter-ul. `TLS-Exporter(label, context, L)` este operația standard din RFC 9846 §7.5, furnizată de biblioteca TLS; hash-ul intern TLS este cel al suitei TLS negociate, fără a-l înlocui cu SHA-384 impus de AHPQ.

Definiți două apeluri independente, cu etichete ASCII exacte, fără NUL, și același context de 68 octeți:

```text
export_ctx = BE16(2) || BE16(2) || id_A[32] || id_B[32]
B_conn = TLS-Exporter("EXPORTER-AHPQ2-LAB-2-binding", export_ctx, 32)
E_control = TLS-Exporter("EXPORTER-AHPQ2-LAB-2-control", export_ctx, 48)

binding_hash = SHA-384(B_conn)
auth_prk = HKDF-Extract-SHA384(salt=48 octeți zero, IKM=E_control)
auth_A = HKDF-Expand-SHA384(auth_prk, "AHPQ2 auth A", 48)
auth_B = HKDF-Expand-SHA384(auth_prk, "AHPQ2 auth B", 48)
```

`B_conn` și binding_hash pot fi tratate ca valori publice de legare la conexiune; nu sunt chei. `E_control`, auth_prk, auth_A și auth_B sunt secrete. Nu folosiți eticheta rezervată `EXPORTER-Channel-Binding` pentru derivarea cheilor: RFC 9266 §4 interzice utilizarea acelui channel binding ca secret. Etichetele dedicate de aici sunt ale profilului experimental, nu sunt prezentate ca înregistrări IANA sau mecanisme standardizate AHPQ.

Calculați exporteri și chei o singură dată pe conexiune. Ștergeți E_control și auth_prk după derivarea auth_A/auth_B. Păstrați auth_A/auth_B până la închiderea conexiunii, inclusiv peste rekey-urile AHPQ; sunt independente de PRK-ul hibrid și nu pot reconstitui traffic secrets. La închidere se șterg și ele. Eroarea oricărui exporter închide conexiunea; nu substituiți zero, certificat sau alt hash public.

Cheile controlului depind de transport, **nu de traffic secrets AHPQ compromise**. Nici B_conn, nici E_control nu se amestecă în IKM-ul hibrid: sursa secretelor experimentale rămâne LWE||X. TLS asigură confidențialitatea și autentificarea transportului, iar acest MAC leagă explicit mesajele de conexiunea și rolul respectiv. Nu revendicați aici un protocol independent de TLS. Un furt al întregii memorii poate include și secretele transportului/controlului; acest caz cere închidere și reautentificare conform §2, nu doar rekey AHPQ.

### 8.3. Control envelope

`payload` pentru class 0 este `E || auth_tag`, cu auth_tag de 48 octeți:

```text
E = magic[4] || version:u16 || suite:u16 || op:u8
    || session_id[32] || base_epoch:u64 || target_epoch:u64
    || transaction_id[16] || step:u8 || body_len:u32 || body
auth_tag = HMAC-SHA384(auth_sender,
           "AHPQ2 control" || BE32(frame_len) || 0x00 || E)
```

Partea fixă E înainte de body are 78 octeți. `op=0`: inițializare (`base=target=0`); `op=1`: rekey (`base=current`, `target=current+1`). `step` definește și expeditorul:

| step | Nume, direcție | body exact |
|---:|---|---|
| 1 | INIT / REKEY_INIT, A→B | `seed_A[32] || padding:u16 || B[20480] || P_A[32]` (20546 B) |
| 2 | RESPONSE, B→A | `U[20480] || V[512] || P_B[32]` (21024 B) |
| 3 | KEY_CONFIRM_A, A→B | `finished_A[48]` |
| 4 | KEY_CONFIRM_B, B→A | `finished_B[48]` |
| 5 | REKEY_COMMIT, A→B | `commit_A[48]` |
| 6 | COMMIT_ACK, B→A | `ack_B[48]` |

`padding` poate fi doar 0 sau 512. Alice propune setarea configurată; Bob acceptă numai dacă politica sa o permite, altfel închide; nu există negociere alternativă în aceeași tranzacție. Rekey păstrează aceeași setare ca sesiunea. Identitățile sunt cele din TLS și nu pot fi schimbate în envelope.

Bob acceptă `session_id` din primul INIT autentic și îl fixează pe conexiune. Toate câmpurile comune trebuie să coincidă în cele șase mesaje ale tranzacției, cu excepția step/body/body_len. INIT duplicat sau altă tranzacție în timpul schimbului nu declanșează lucru LWE suplimentar. Nu există retransmitere la nivel AHPQ; TLS oferă livrare ordonată sau eroare. Într-un flux valid un control duplicat/în afara stării produce eroare de protocol și închidere; nu produce Matrix Ruin matematic.

La recepția unui control: validați întâi framing-ul și limitele publice, apoi MAC-ul cu cheia rolului expeditorului, apoi câmpurile comune, starea și body-ul canonic. Abia după acestea alocați matricele sau executați LWE/X25519. `auth_tag` se verifică în timp constant. Numai INIT autentic poate fixa session_id; un pachet neautentic nu poate modifica starea sau porni o operație scumpă.

## 9. Etapa 9: transcript, HKDF și confirmare

### 9.1. Transcript fără circularitate

Fie `E1` și `E2` octeții E ai INIT și RESPONSE, fără tag-ul exterior. Calculați:

```text
TH = SHA-384("AHPQ2 transcript" || id_A || id_B || binding_hash
             || LP(E1) || LP(E2))
```

TH include indirect seed, suite, roluri, ambele chei publice, ciphertext LWE, padding, session_id, epocile și transaction_id. Nu include Finished; astfel derivarea nu este circulară. Pentru fiecare epocă se construiește alt transcript, nu se reutilizează TH vechi.

### 9.2. Schedule exact

```text
IKM = K_LWE[32] || X[32]                    # exact 64 octeți, în această ordine
salt = SHA-384("AHPQ2 extract" || TH)
PRK = HKDF-Extract-SHA384(salt, IKM)         # 48 octeți
```

Definiți funcția comună de expandare (nu este `HKDF-Expand-Label` din TLS):

```text
Expand(secret, label, context, L) = HKDF-Expand-SHA384(secret, info, L)
info = "AHPQ2" || BE16(L) || LP(ASCII(label)) || LP(context)
```

L și dimensiunile sunt verificate înainte de conversii. Fie `e = target_epoch`, `d=0` pentru A→B și `d=1` pentru B→A, `g=0` inițial:

```text
T[d,0] = Expand(PRK, "traffic", TH || BE64(e) || byte(d), 48)
F_A    = Expand(PRK, "finished A", TH, 48)
F_B    = Expand(PRK, "finished B", TH, 48)
C_A    = Expand(PRK, "commit A", TH, 48)
C_B    = Expand(PRK, "commit B", TH, 48)

ctx(d,g) = TH || BE64(e) || byte(d) || BE32(g)
K[d,g]   = Expand(T[d,g], "key", ctx(d,g), 32)
IV[d,g]  = Expand(T[d,g], "iv",  ctx(d,g), 12)
```

Nu păstrați PRK sau un master secret din care pot fi reconstruite secretele vechi după ratchet. După derivarea T/F/C se șterg PRK, IKM, K_LWE și X. F/C se șterg după tranziție; la eșec se șterg toate secretele pending. Ambele noduri cunosc T/K/IV pentru ambele direcții, dar API-ul le expune separat pentru transmitere și recepție.

### 9.3. Finished și commit

Fiecare valoare are exact 48 octeți, verificată în timp constant:

```text
finished_A = HMAC-SHA384(F_A, "AHPQ2 confirm A" || TH)
finished_B = HMAC-SHA384(F_B, "AHPQ2 confirm B" || TH || finished_A)
commit_A = HMAC-SHA384(C_A, "AHPQ2 commit" || TH || finished_A || finished_B)
ack_B = HMAC-SHA384(C_B, "AHPQ2 ack" || TH || commit_A)
```

Valorile intră în body-urile step 3–6 și sunt acoperite și de MAC-ul TLS-bound al envelope-ului. Confirmarea dovedește posesia materialului derivat în contextul autentificat; un hash public al transcriptului nu ar fi suficient. Un eșec FO se observă în exterior numai ca eșec generic de schimb/confirmare, fără mesaj „bitul μ a fost greșit”. Nu logați valorile secrete pentru diagnostic.

## 10. Etapa 10: framing AES-256-GCM și anti-replay

### 10.1. Header și corp

Pentru class 1, payload este `H || ciphertext || tag[16]`:

```text
H = magic[4] || version:u16 || suite:u16 || session_id[32]
    || epoch:u64 || direction:u8 || generation:u32
    || sequence:u64 || type:u8 || ciphertext_len:u32
```

Header-ul are exact **66 octeți**. `direction=0` A→B, `1` B→A. `type=0` APPLICATION, `1` KEY_UPDATE, `2` CLOSE. Pentru orice tip:

```text
plaintext = BE32(payload_len) || payload || padding_bytes
```

Fără padding: padding_bytes este gol. Cu padding 512: se adaugă exact `(-(4+payload_len)) mod 512` octeți CSPRNG, între 0 și 511. Lungimea totală devine multiplu de 512; un mesaj mare poate ocupa mai multe blocuri. Padding-ul nu ascunde momentul transmiterii, numărul de blocuri sau toate metadatele. Lungimea maximă 16896 provine din rotunjirea lui 4+16384. La recepție se verifică exact lungimea permisă și lungimea minimă de padding prescrisă; padding-ul este ignorat doar după autentificare.

`ciphertext_len = len(plaintext)` exclude tag-ul. `frame_len = 1 + 66 + ciphertext_len + 16`. AAD este **`BE32(frame_len) || 0x01 || H`**, exact octeții primiți/emişi. Nu reserializați un JSON echivalent.

### 10.2. Nonce și criptare

```text
N = IV[d,g] XOR (0x00000000 || BE64(sequence))
(ciphertext, tag) = AES-256-GCM-Encrypt(K[d,g], N, plaintext, AAD)
```

Tag-ul de 128 biți este produs și verificat de biblioteca AEAD, nu calculat printr-un hash separat. Nonce-ul nu se transmite, fiind reconstructibil. Nu se derivă o altă cheie AES din nonce, spre deosebire de demonstratorul inițial. Cheia și IV-ul sunt fixe pe `(session_id, epoch, direction, generation)`.

Secvența începe la 0, independent în fiecare direcție și generație. Fiecare record, inclusiv KEY_UPDATE/CLOSE, consumă un număr. Rezervați secvența înainte de criptare; dacă o scriere eșuează după criptare, închideți conexiunea, fără reutilizarea acelei stări. Nu clonați starea emițătorului și nu permiteți doi writeri care citesc același contor. Nu există retransmitere prin recriptare cu același nonce.

### 10.3. Recepție și replay pe flux ordonat

Receptorul menține `expected_seq` numai pentru direcția sa RX și generația activă. Verifică session, epoch, direcția, generation, type, dimensiunile și `sequence == expected_seq` înainte de AEAD. Nu caută chei vechi și nu derivă generații arbitrare indicate de un header neautentificat.

Mesajele cu secvență mai mică sunt replay; cele cu secvență mai mare sunt în afara ordinii. Ambele se resping fără schimbarea contoarelor criptografice/cheilor. După verificarea GCM, verifică structura plaintext-ului și numai apoi actualizează contorul și livrează payload-ul exact o dată. Tag invalid: drop, fără increment de expected_seq, fără ratchet, fără modificarea lui A. Într-un TLS sănătos asemenea erori indică de obicei un peer defect.

Politica normativă de respingere pentru această suită este următoarea:

- Un frame trunchiat, o lungime/codificare structural imposibilă, class/type/direction necunoscut sau un control class=0 invalid închide conexiunea. Nu încercați resincronizarea prin căutarea magic-ului în flux.
- Un record class=1 bine format, primit într-o stare care permite RX, dar cu session/epoch/direcție/generation/sequence nepotrivit sau tag invalid este consumat integral și respins. Nu este încercat cu altă cheie. Crește numai `rejected_records`, contor operațional al conexiunii, niciodată seq/generation/epoch. Acest contor pornește la 0, nu se resetează la un mesaj valid, ratchet sau rekey; a 32-a respingere închide conexiunea.
- Prima astfel de respingere armează `rx_stall_deadline = now_monotonic + 10 s`, dacă nu există deja. Alte respingeri nu prelungesc termenul. Numai un record valid, semantic corect și cu secvența așteptată îl dezarmează. Dacă termenul expiră, se închide conexiunea. O promovare de epocă nu îl dezarmează și nu îl prelungește. În timpul rekey-ului, termenul tranzacției se aplică independent; primul termen expirat închide conexiunea.
- Într-o stare care interzice orice record class=1, primirea lui este eroare de protocol și închide conexiunea. Un record autentic cu plaintext semantic invalid închide de asemenea conexiunea.

Motivul termenului RX: pe fluxul ordonat, dacă peer-ul a consumat o secvență cu un record invalid, record-urile ulterioare nu pot umple automat acea lipsă. Receptorul nu sare peste secvență și nu schimbă cheile pentru a continua; termenul limitează blocarea. Un peer care a emis doar un replay suplimentar poate încă furniza record-ul așteptat în termen. Nu există retransmitere AHPQ și nu se recriptează un mesaj cu un nonce deja folosit.

După un plaintext autentic, dar semantic invalid (padding/type/control), închideți conexiunea: nu reluați traficul cu o stare ambiguă. Invalizii nu șterg implicit starea sesiunii încă active; ștergerea de cleanup la închiderea explicită este distinctă de Matrix Ruin.

Nu este necesar un HashSet de nonce-uri sau o fereastră glisantă nelimitată. UDP, reordonarea legitimă și retransmisia aplicației nu sunt suportate; ar necesita alt profil, replay window și reguli noi de păstrare a cheilor.

### 10.4. Limite de laborator

Pentru fiecare cheie direcțională/generație, inclusiv KEY_UPDATE/CLOSE: maximum `2^16` record-uri și `2^26` octeți de plaintext AEAD. Contoarele includ padding-ul și prefixul interior de lungime. Rezervați un record și 512 octeți pentru KEY_UPDATE; înaintea fiecărei emiteri APPLICATION/CLOSE, verificați că record-ul și rezerva încap, altfel efectuați mai întâi update-ul. Controalele class=0 nu folosesc AES și nu consumă acest buget. Receptorul verifică aceleași limite înainte de a accepta record-ul; depășirea autentificată este eroare de protocol și închide conexiunea. Aceste praguri sunt alegeri conservatoare de laborator, nu o analiză completă a avantajului de falsificare GCM. Limita de 32 record-uri respinse este per conexiune, conform §10.3. Limitați separat rata conexiunilor și alocările de handshake.

Nici seq, generation, nici epoch nu pot face wrap. Când TX generation este u32::MAX și un timer/buget cere încă un update, Alice suspendă TX și inițiază full rekey; dacă era deja în pregătire/pending, continuă numai tranzacția, fără record-uri vechi suplimentare. Bob nu poate iniția full rekey și nu există REKEY_REQUEST în această suită: închide conexiunea în această situație, chiar dacă Alice nu a trimis încă INIT. Nu trimite generation=0 sub aceeași epocă. RX la generația maximă acceptă numai traficul încă în buget; un update care ar face wrap închide conexiunea. La epoch u64::MAX și necesitatea următorului rekey, Alice închide; reconectarea creează sesiune nouă. Nicio epuizare nu justifică rollback sau continuare peste buget. Nu persistați T/K/IV/seq pentru reluare după crash. După restart se creează TLS și session_id noi, fără reutilizarea secretelor.

## 11. Etapa 11: ratchet simetric direcțional

Pentru direcția d la generația g:

```text
T[d,g+1] = Expand(T[d,g], "update", TH || BE64(e) || byte(d) || BE32(g+1), 48)
K[d,g+1], IV[d,g+1] se derivă cu ctx(d,g+1)
```

Unicul payload KEY_UPDATE este `BE32(g+1)`. Se transmite într-un record autentic **sub cheia generației g**, cu secvența următoare din g. Expeditorul îl pune integral în coada ordonată, apoi trece TX la g+1, cu sequence=0, și șterge T/K/IV vechi din acea direcție. Dacă enqueue/write nu poate asigura ordinea, închide conexiunea; nu revine la cheia veche.

Receptorul autentifică KEY_UPDATE cu RX(g), verifică exact g+1, derivă și activează RX(g+1), expected_seq=0, apoi șterge RX(g). Următorul record din aceeași direcție este sub noua generație. Nu trebuie ACK separat deoarece transportul este fiabil și ordonat: dacă update-ul nu poate fi livrat, conexiunea nu continuă. Această regulă nu poate fi transferată pe UDP.

Fiecare nod controlează numai TX-ul său. Un update A→B nu rotește B→A. Update-uri simultane în direcții opuse sunt permise. Pregătirea/pending de full rekey suspendă **inițierea de record-uri TX noi** APPLICATION/KEY_UPDATE în fiecare nod din momentul barierei sale locale; nu împiedică procesarea update-urilor RX deja aflate în zbor înaintea barierei remote. În particular, Alice în WaitResponse acceptă APPLICATION/KEY_UPDATE/CLOSE valide din e până la RESPONSE. Bob le-a serializat înainte de RESPONSE, iar Alice trebuie să proceseze KEY_UPDATE pentru a putea decripta record-urile vechi ulterioare. După RESPONSE, Alice nu mai acceptă record-uri din e. Bob nu mai acceptă record-uri din e după INIT. În inițializare nu există e vechi și nu se permite această excepție.

Timerul orientativ este 5 s monotone per TX, pornit la activarea epocii și repornit la fiecare update TX; limita de volum are prioritate. Un receptor fără mesaje noi nu avansează pe baza propriului ceas. Dacă timerul de full rekey și cel de update devin scadente simultan la Alice, full rekey are prioritate; frame-urile deja serializate se păstrează în ordinea existentă.

**Limitare esențială:** deținătorul T[g] poate deriva T[g+1], T[g+2] etc. Ratchet-ul poate proteja trecutul după ștergere, nu recuperează singur securitatea după compromis. Dacă se păstrează PRK/master/seed-uri pentru toate generațiile, nici această protecție a trecutului nu mai este susținută.

## 12. Etapa 12: Full Hybrid Rekey autentificat

### 12.1. Declanșatoare și entropie nouă

Alice inițiază orientativ după 60 s sau după `2^28` octeți AEAD trimiși de ea în epocă, oricare apare întâi. Sunt valori de demo, configurabile local; nu trebuie să coincidă ceasurile. Bob își respectă independent limitele per cheie prin ratchet. Numai INIT autentic coordonează o epocă nouă; timestamp-ul nu determină numărul epocii.

La fiecare schimb complet se generează de la zero: seed_A, seed_S, seed_E, z, μ, a și b. Se repetă LWE+FO, X25519 și HKDF. Noua IKM nu conține vechiul traffic secret. Nu este suficientă doar schimbarea matricei publice. Legătura cu sesiunea există prin contextul autentificat și epocile din transcript.

### 12.2. Bariera aplicației și secvența celor 6 mesaje

1. **Alice:** trece în PreparingInit, oprește serializarea de aplicație/KEY_UPDATE, lasă să fie ordonate frame-urile deja pregătite, creează pending(e+1), trimite INIT și trece în WaitResponse. Cererile de aplicație necriptate rămân într-o coadă bounded sau primesc backpressure; ele nu primesc secvențe din epoca veche. Păstrează active(e) pentru recepția APPLICATION/KEY_UPDATE/CLOSE valide deja aflate în zbor, inclusiv în timpul pregătirii INIT.
2. **Bob:** primește INIT autentic, verifică e→e+1, suspendă TX aplicație/KEY_UPDATE. Ordonează orice record pregătit anterior înainte de RESPONSE; generează μ/b și trimite RESPONSE. Păstrează active(e), plus pending(e+1).
3. **Alice:** poate primi record-uri vechi până la RESPONSE. RESPONSE este bariera B→A: după ea Bob nu mai trimite aplicație în e. Alice decapsulează, derivă pending și trimite KEY_CONFIRM_A.
4. **Bob:** verifică confirmarea lui Alice, apoi trimite KEY_CONFIRM_B. După INIT nu mai acceptă record-uri vechi A→B: fluxul Alice a plasat INIT după toate acestea.
5. **Alice:** verifică KEY_CONFIRM_B și trimite REKEY_COMMIT. Încă nu expediază aplicație în noua epocă. După RESPONSE nu mai acceptă aplicație în e.
6. **Bob:** verifică commit, pregătește ACK, îl pune înaintea oricărei aplicații noi în coada ordonată, promovează pending și retrage active(e). Poate pune apoi aplicație e+1 după ACK. **Alice** verifică ACK, promovează pending și retrage e; abia acum transmite aplicație e+1.

Inițializarea utilizează aceiași pași cu op=0, target=0 și fără active anterior. Niciun payload de aplicație nu se livrează înainte de activare. Bob poate primi aplicație nouă de la Alice numai după ce aceasta a verificat ACK; Alice citește ACK înaintea aplicației noi a lui Bob prin ordinea fluxului.

**Nu există comutare simultană atomică pe două calculatoare.** Temporar Bob poate fi activ în e+1 iar Alice în așteptarea ACK. Siguranța rezultă din barieră, ordinea fluxului și interdicția revenirii la e. Dacă ACK se pierde odată cu transportul sau un proces cade, sesiunea se închide. Nu restabiliți cheile vechi din backup pentru a continua.

### 12.3. Eșec, concurență și timeout

Doar o tranzacție pending pe conexiune; nu există inițiere completă simultană deoarece Bob nu inițiază. Evenimentele de timer repetate se comasează. Un KEY_UPDATE deja serializat înainte de INIT/RESPONSE este procesat în ordine; după barieră este eroare. Nu efectuați timeout rollback. Dacă orice MAC de control class=0, Finished, commit sau ACK eșuează ori termenul tranzacției de 10 s expiră, se închide conexiunea și se șterg active și pending în cleanup. Tag-urile GCM ale record-urilor RX permise urmează separat §10.3. Politica nouă D5 sacrifică disponibilitatea în caz de eșec în schimbul unei tranziții mai simple de verificat.

Timeout-urile se măsoară local, cu ceas monoton; nodurile nu compară timestamp-uri și nu trebuie să expire simultan. TLS are un termen de handshake de 10 s de la pornirea locală a handshake-ului. După mTLS, Alice are maximum 10 s pentru pregătirea și enqueue-ul INIT inițial, iar Bob maximum 10 s pentru acceptarea acelui INIT autentic. La un rekey, PreparingInit are de asemenea maximum 10 s; traficul primit nu prelungește pregătirea. Termenul tranzacției este de 10 s de la enqueue-ul INIT la Alice, respectiv de la acceptarea INIT autentic la Bob, și acoperă tot schimbul până la promovarea locală. Nu se repornește la RESPONSE sau confirmări. Orice termen aplicabil expirat închide conexiunea; nu se trimite un ABORT sub chei vechi și nu se continuă cu ele. Operațiile criptografice trebuie să verifice termenul înainte de enqueue/acceptare/promovare; rezultatul unei operații terminate după expirare este eliminat.

Pregătirea INIT și promovarea unei epoci sunt evenimente serializate cu reader-ul/writer-ul și actualizările RX/TX. Dacă pregătirea LWE rulează într-un worker, acesta livrează numai rezultatul pentru transaction_id-ul încă pending; nu deține o copie clonată a stării de trafic. După Closed, rezultatele întârziate nu pot reactiva sesiunea. Erorile de RNG, alocare sau criptografie închid și curăță sesiunea; nu se folosește un rezultat parțial.

PCS este numai o proprietate urmărită, condiționată de secrete proaspete necunoscute atacatorului, o componentă de schimb sigură, combiner sigur, autentificare intactă și remedierea accesului la endpoint. Protocolul nu șterge informația deja aflată la atacator și nu îi retrage cheile deja furate.

## 13. Etapa 13: Matrix Ruin v2 = retragere controlată

La punctul local de promovare descris mai sus, într-o singură operație de stare:

1. Înlocuiți epoch activ și marcați epoca veche drept definitiv retrasă pe această conexiune.
2. Eliminați orice posibilitate de lookup/fallback la cheile ei; un record vechi se respinge chiar dacă tag-ul ar fi valid.
3. Ștergeți T/K/IV vechi, bufferele plaintext temporare ale epocii vechi, starea AEAD și orice copie de secret; resetați contoarele criptografice numai în obiectul noii epoci, cu chei noi. Cererile de aplicație încă necriptate, păstrate în coada bounded pentru noua epocă, nu sunt secrete de trafic ale epocii retrase și nu trebuie pierdute la promovare; se curăță la închiderea sesiunii.
4. Ștergeți secretele LWE/X25519 și de confirmare rămase; S/z ale tranzacției nu mai sunt utile după confirmare. Eliberați A și seed-ul vechi când nu mai sunt folosite. Ele sunt publice; ștergerea lor nu produce securitatea.

API sugerat: `retire_old_epoch(old, confirmed_new)`, unde `confirmed_new` nu poate fi creat fără tranziția validă. Nu expuneți un `set_epoch(n)` arbitrar.

**Interzis:** `A_new=A_old+delta` la tag invalid; ruin_seed din timp și pachet invalid; increment unilateral epoch; resetarea replay state păstrând aceeași cheie/IV; „otrăvirea” matricei ca răspuns la un replay. Aceste comportamente din cod/PDF permit desincronizare și DoS și nu aparțin v2.

`zeroize` reduce persistența secretelor în bufferele controlate, fără să garanteze ștergerea fizică a tuturor copiilor, registrelor, swap-ului, dump-urilor sau memoriei altui proces. Folosiți ownership, buffere zeroizing, fără Clone/Debug pentru secrete; verificați ce suportă tipurile bibliotecii AEAD. Nu promiteți eliminarea garantată printr-un simplu `Drop`.

## 14. Etapa 14: continuarea ciclului și mașina de stări

După promovare: epoch e+1, generații TX/RX=0, secvențe TX/RX=0, chei/IV-uri noi. Aplicația continuă prin AES-GCM, ratchet-ul simetric rulează periodic, iar următorul INIT va pregăti e+2. Nu apare un algoritm matematic nou la etapa 14.

| Rol / stare | Eveniment admis | Acțiune / stare următoare |
|---|---|---|
| Ambele, TransportAuth | mTLS și autorizare reușite | Alice ReadyInit, Bob WaitInit |
| Alice ReadyInit / Active | inițiere locală | suspendă TX aplicație/update, pregătește pending → PreparingInit |
| Alice PreparingInit | INIT pregătit în termen | ordonează step1 → WaitResponse |
| Alice PreparingInit / WaitResponse, numai rekey | APPLICATION veche validă înainte de RESPONSE | livrează, avansează RX seq; rămâne în stare |
| Alice PreparingInit / WaitResponse, numai rekey | KEY_UPDATE vechi valid înainte de RESPONSE | rotește RX vechi; rămâne în stare |
| Alice PreparingInit / WaitResponse, numai rekey | CLOSE vechi valid înainte de RESPONSE | Closed, cleanup active și pending |
| Bob WaitInit / Active | step1 valid | pregătește pending, step2 → WaitConfirmA |
| Alice WaitResponse | step2 valid | derivă pending, step3 → WaitConfirmB |
| Bob WaitConfirmA | step3 valid | step4 → WaitCommit |
| Alice WaitConfirmB | step4 valid | step5 → WaitAck |
| Bob WaitCommit | step5 valid | ordonează step6, promovează/retrage → Active |
| Alice WaitAck | step6 valid | promovează/retrage → Active |
| Ambele Active | APPLICATION valid | livrează, avansează RX seq |
| Ambele Active | KEY_UPDATE valid în RX | rotește doar RX |
| Ambele Active, TX generation < u32::MAX | timer/buget TX, fără full rekey prioritar | KEY_UPDATE, rotește doar TX |
| Alice Active | update cerut cu TX generation=u32::MAX | PreparingInit pentru full rekey, fără wrap |
| Bob Active | update cerut cu TX generation=u32::MAX | Closed; nu poate iniția rekey |
| Ambele Active | CLOSE valid, payload gol | închide și șterge starea |
| Orice stare | termen aplicabil expirat / eroare fatală conform §10.3 | Closed, fără rollback |
| Orice stare | TLS EOF/eroare/incident confirmat | Closed, cleanup |

În PreparingInit și WaitResponse Alice acceptă încă RX(e), inclusiv KEY_UPDATE/CLOSE, până la bariera RESPONSE. În celelalte stări pending nu se acceptă niciun record class=1. În inițializare nu există o epocă activă și nicio stare pending nu acceptă class=1. Nicio aplicație pending nu este livrată prematur. Record-urile respinse în stările care permit RX urmează exact politica și termenul din §10.3, fără schimbarea stării criptografice; nu există alte politici configurabile de drop/close în această suită. În Closed orice intrare este respinsă; reconectarea creează un obiect Session nou.

Un drop de record neautentic nu produce o tranziție criptografică; limitele de abuz și termenul RX pot produce doar închiderea. Controalele class=0 cu MAC invalid, controalele în afara stării și erorile structurale de framing închid sesiunea. Erorile locale trebuie să distingă diagnosticul pentru teste fără a trimite detalii despre FO/secrete pe rețea. CLOSE are payload gol; în timpul pending un nod poate închide local transportul și executa cleanup, dar nu poate încălca bariera printr-un CLOSE criptat sub epoca veche după INIT/RESPONSE.

## 15. Structura proiectului Rust și API-uri

```text
Cargo.toml
Cargo.lock
src/
  lib.rs
  params.rs             # constante, suite, limite
  codec.rs              # BE/LE explicite, LP, parsare bounded
  rng.rs                # OS CSPRNG; sursă injectabilă doar în teste
  matrix.rs             # Matrix cu dimensiuni verificate, mod q
  noise.rs              # CBD12 exact
  lwe.rs                # KeyGen, EncryptDet, Decode
  kem.rs                # FO și implicit rejection
  classical.rs          # X25519 și all-zero check
  transcript.rs         # E1/E2 canonic, TH
  kdf.rs                # HKDF, Expand, schedule
  auth.rs               # identități TLS, exporter, MAC control
  record.rs             # header, padding, AES-GCM, nonce
  traffic.rs            # TX/RX, seq, generation, bugete
  ratchet.rs            # KEY_UPDATE direcțional
  rekey.rs              # tranzacție în șase mesaje
  retirement.rs         # Matrix Ruin v2
  session.rs            # mașina de stări și ownership
  transport.rs          # adaptor mTLS și flux ordonat
  error.rs
  bin/demo.rs           # două procese locale, mesaje și rotații
tests/
  vectors/              # JSON numai pentru fixture-uri, cu octeți hex
  kem_vectors.rs
  codec_negative.rs
  record_replay.rs
  ratchet_flow.rs
  rekey_flow.rs
  tls_auth.rs
  fault_injection.rs
benches/
  lwe.rs
  records.rs
fuzz/
  fuzz_targets/codec.rs
  fuzz_targets/state_events.rs
```

Interfețe conceptuale (nu cod compilabil/copiat ca API existent):

```rust
// Tipurile verificate garantează dimensiunile/codificările canonice.
fn keygen(seed_a: SeedA, rng: &mut SecureRng) -> Result<(PublicKey, SecretKey)>;
fn encapsulate(pk: &PublicKey, rng: &mut SecureRng) -> Result<(KemCt, KemSecret)>;
fn decapsulate(sk: &SecretKey, ct: &KemCt) -> KemSecret; // nu returnează valid
fn send_application(&mut self, data: &[u8]) -> Result<()>;
fn receive_frame(&mut self, frame: Frame) -> Result<Option<ApplicationMessage>>;
fn initiate_rekey(&mut self) -> Result<()>; // numai Alice
fn update_tx(&mut self) -> Result<()>;
fn close(&mut self) -> Result<()>;
```

`Session` deține `ActiveEpoch`, cel mult un `PendingEpoch`, cheile auth_A/auth_B ale conexiunii, rejected_records, rx_stall_deadline și termenele locale. `ActiveEpoch` conține epoch/TH/A și obiecte TX/RX separate. `TrafficState` conține generation, T, K, IV, next_seq, contoare și timer; `PendingEpoch` conține numai materialul necesar stării curente. Promovarea nu resetează rejected_records sau un rx_stall_deadline armat. API-ul de aplicație nu primește acces la chei sau la contor. Nu se folosește o singură `chain_key` pentru tot protocolul.

Biblioteci propuse: `sha3` pentru SHAKE/SHA3, `sha2` pentru SHA-256/384, `hmac`, `hkdf`, `aes-gcm`, `x25519-dalek`, `subtle`, `zeroize`, o sursă OS RNG și un transport TLS 1.3 matur (de exemplu `rustls` cu un provider compatibil). Nu implementați AES, GHASH, X25519 sau HKDF de la zero. scrypt dispare din schedule-ul acestui profil; parolele umane ar necesita un mecanism separat, în afara scopului.

Nu se fixează aici versiuni de crate neverificate. Implementatorul trebuie să aleagă un set compatibil, să fixeze versiunile în Cargo.lock și să verifice suportul de zeroizare, exporter, mTLS și RNG în documentația curentă a versiunilor alese. Nu combinați mecanic versiuni incompatibile de `rand_core`. API-urile concrete ale bibliotecilor nu sunt definite de acest README; cerințele normative sunt operațiile, octeții și tranzițiile de aici.

## 16. Teste obligatorii și criterii de acceptare

Testele de mai jos sunt criterii pentru implementarea Rust viitoare. Nu există aici o implementare Rust testată, un test mTLS real sau un audit de securitate. Revizia 2 include însă vectori deterministici calculați și verificați pentru operațiile descrise în §16.0; aceștia permit verificarea implementării fără a inventa valorile așteptate.

### 16.0. Vectori deterministici incluși

Fișierul însoțitor [AHPQ2-LAB-2-vectors.json](AHPQ2-LAB-2-vectors.json) conține intrările, pk, U/V, derivările intermediare, cele șase frame-uri de control și record-uri AES-GCM în hex complet. Cheile și seed-urile din el sunt **publice, exclusiv pentru teste**. A nu este duplicată integral în JSON: seed_A, primii 16 coeficienți și digestul SHA3-256 permit verificarea generării sale.

Intrările de bază sunt: seed_A=`00` repetat de 32 ori, seed_S=`11`×32, seed_E=`22`×32, z=`33`×32 și μ=`44`×32. X25519 folosește exemplul Alice/Bob din RFC 7748 §6.1. Pentru testarea schedule-ului se injectează direct id_A=`55`×32, id_B=`66`×32, session_id=`77`×32, transaction_id=`88`×16, B_conn=`99`×32 și E_control=`aa`×48. Aceste identități/exporteri sunt intrări sintetice la limita adaptorului TLS, nu certificate reale și nu rezultate ale unui handshake TLS de test. op/base/target sunt 0, iar padding-ul INIT este 0.

Rezultatele compacte de referință sunt următoarele; digesturile matricelor folosesc serializarea canonică u16 little-endian:

```text
SHA3-256(serialize(A)) = f8a7087a3183107b173c41671e628913ed0d916b669dac1074ae94f39b888a2a
SHA3-256(pk)           = 085faa60a39431a36a8c9b83ba6570ea18d2c7fc6cee3778e86a6ca9854b7720
SHA3-256(ct)           = 5b03a52b20a266fb316ee592eece5ca7d4bd7740bc7c8ef6599f8e4a55904335
K_LWE                 = 856656db219455f2841863951f5393532e743135fc1c93f8f703f7f6f9d48ca8
TH                    = 4028e12463d08bdb0a9c17ec5d65eabae588f316d88c557c99274d4ee000d74fa66c5e2de8ae20a9792cca5e861c49d8
PRK                   = 2b5f1b53a5bc20dfc2d915a69b65e0d4825e0dc5c9286af64071ecc0e58be51d33aad92746b9f1e514b1ae1a3e76d618
K[A→B,0]              = 086f4d58597886dd19092aec377b81550a51634a728f1e82d5a1135205a83253
IV[A→B,0]             = 47f5bb47bfa499b26b7c52cd
```

Pentru acest caz, μ′=μ și recriptarea coincide octet cu octet. Cazul negativ modifică numai `U[0,0] = (U[0,0]+1) mod q`: decodarea încă produce același μ, dar recriptarea diferă, deci decapsularea trebuie să aleagă secretul implicit din z. Rezultatul lui este în JSON. API-ul de producție continuă să nu expună bitul valid.

Verificări efectuate la generarea vectorilor: fiecare produs matricial integral a fost comparat între acumulare scalară cu întregi Python și operații NumPy int64; fiecare coeficient al samplerelor a fost comparat cu un calcul scalar separat; s-au verificat anularea din W, decodarea și recriptarea FO. HMAC/HKDF-SHA-384 au fost comparate cu Node/OpenSSL, inclusiv operația HKDF nativă pentru Expand-urile pornite din PRK-ul hibrid. Cheile și rezultatul X25519 au fost verificate cu OpenSSL față de exemplul RFC 7748. AES-GCM a fost calculat și decriptat cu Node/OpenSSL, iar un tag modificat a fost respins. Aceste verificări reduc riscul unor greșeli de transcriere; nu sunt implementări complet independente ale tuturor primitivelor și nu demonstrează securitatea protocolului.

Primele trei record-uri JSON ilustrează APPLICATION la (g=0,seq=0), KEY_UPDATE la (g=0,seq=1), apoi APPLICATION la (g=1,seq=0), toate A→B. Cazul cu padding=512 este un **test unitar alternativ** cu stare injectată, nu continuarea transcriptului care a negociat padding=0. Fiecare caz alternativ este izolat; nu reutilizați perechile key/nonce din fixture-uri într-o sesiune reală. Testele protocolului trebuie să derive separat un transcript cu padding=512 și să acopere întregul flux negociat.

Implementatorul compară octeții compleți disponibili în JSON și rezultatele compacte de aici înaintea testelor de integrare. Dacă fișierul însoțitor lipsește, valorile compacte și intrările din acest paragraf permit verificări de bază, dar trebuie recuperate sau reconstruite și comparate fixture-urile complete înainte de acceptarea funcțională.

### 16.1. Matematică și KEM

- Vectori deterministici pentru SHAKE→A, sampler pentru fiecare domeniu, bit ordering, B/U/V, μ′, recriptare, K_LWE și ramura implicită. Folosiți fixture-uri cu seed-uri publice de test; comparați octeții întregi, nu doar lungimi.
- Referință independentă simplă pentru operațiile matriciale și vectorii KEM, fără reutilizarea funcțiilor de producție care ar copia aceleași greșeli. Capturați fixture-urile abia după comparația dintre cele două implementări; nu inventați rezultate în README.
- Teste de prag Decode pentru w=0,8191,8192,16384,24575,24576,32767; μ cu 0x80/0x01 verifică MSB-first și limitele de rând.
- Identitatea W și anularea S′AS pe matrici mici generate pentru test; comparație aritmetică u64 vs wrapping pe dimensiunile reale.
- Roundtrip-uri pentru multe seed-uri independente; înregistrați eșecurile fără a le ascunde. Absența eșecurilor empirice nu demonstrează o probabilitate astronomic mică.
- Ciphertext canonic modificat: test intern confirmă selecția `SHA3-256(z || H(ct))` când recriptarea diferă; aceeași intrare produce aceeași ieșire. Un test separat poate forța nepotrivirea într-un helper exclusiv de test. Nu presupuneți că orice ciphertext ales arbitrar trebuie să fie invalid.
- Lungime impară, trunchiată, prea mare și coeficient ≥q: eroare publică, fără panică. Cheia secretă nu poate fi folosită cu alt seed_A.

### 16.2. Primitive și schedule

- Vectori oficiali RFC 7748 pentru X25519; chei low-order/all-zero respinse la nivelul schimbului; perechi efemere noi la rekey.
- Vectori oficiali HKDF și AES-GCM adecvați variantelor folosite; pentru SHA-384 comparați și cu o implementare independentă. Nu aplicați rezultate SHA-256 ca rezultate SHA-384.
- Vectori întregi pentru TH, salt, PRK, toate etichetele Expand, T/K/IV/F/C și Finished. Modificarea rolului, identității, session_id, seed-ului, B, U/V, X25519, padding-ului sau epoch-ului schimbă contextul și împiedică confirmarea.
- A și B au aceeași cheie pentru aceeași direcție; cheile pentru direcții/scopuri/generații diferite sunt distincte în fixture-uri. Lungimea IKM este 64, fără trunchiere sau XOR între componente.

### 16.3. Record-uri, ratchet și replay

- APPLICATION în ambele direcții, inclusiv gol și 16384 octeți, cu și fără padding; lungimi exact 512 la limita corespunzătoare și 16896 la maxim.
- Modificarea fiecărui câmp AAD, ciphertext-ului sau tag-ului nu livrează plaintext. GCM invalid, replay și seq prea mare nu modifică starea activă ori expected_seq.
- Instrumentați emițătorul în teste: niciun `(key, nonce)` nu se repetă, inclusiv la controale, scrieri eșuate, update și rekey. Teste pentru concurență cu un singur writer și interzicerea clonării stării.
- KEY_UPDATE urmat imediat de aplicație: receptorul citește corect noua generație. Update în ambele direcții, duplicate, salt de generație, header nou fără update și wrap sunt acoperite.
- Epuizarea bugetului declanșează update înaintea încălcării limitei; se rezervă spațiul controlului. RX respinge depășirea autentificată. 32 record-uri respinse pe conexiune închid fără regenerare unilaterală; mesajele valide, ratchet-ul și promovarea unei epoci nu resetează acest contor.
- O respingere urmată de record-ul valid așteptat dezarmează termenul RX; numai alte respingeri nu îl prelungesc. Termenul expirat închide fără avansarea expected_seq. Cadrele structural imposibile și controalele class=0 cu MAC invalid închid imediat.
- Forțați generation=u32::MAX prin fixture, nu prin miliarde de update-uri: Alice inițiază full rekey, Bob închide, niciun rol nu face wrap și niciun record peste buget nu este emis.

### 16.4. Tranziția completă, retragere și autentificare

- Test integrare cu două noduri/procese: mTLS → șase mesaje → trafic → ratchet → full rekey → trafic nou. Nu împărțiți în memorie secretele celor două noduri pentru a simula confirmarea.
- Injectați oprirea/eroarea după fiecare dintre cele șase mesaje, în special după commit și înainte de ACK. Nicio parte nu livrează aplicație cu o cheie neconfirmată și nu revine la epoca veche. După timeout ambele se închid când observă eroarea transportului.
- Date vechi în zbor înainte de INIT/RESPONSE sunt acceptate doar înaintea barierei corecte. Date vechi după barieră, controale duplicate, transaction_id greșit, e+2 și downgrade de suită sunt respinse.
- Cursa obligatorie: Bob serializează KEY_UPDATE vechi și apoi APPLICATION; Alice intră în PreparingInit/WaitResponse; Bob primește INIT și ordonează RESPONSE după cele două record-uri. Alice procesează update-ul și aplicația, apoi RESPONSE. Un KEY_UPDATE vechi după RESPONSE este eroare. Acoperiți și CLOSE vechi înainte de barieră, update-uri simultane și timer full rekey + timer update scadente simultan.
- După retragere, un record din e cu tag corect sub cheia veche este respins. Un pachet invalid anterior retragerii nu alterează A/T/K/IV.
- Certificat necunoscut, expirat, identitate neautorizată sau peer fără certificat: AHPQ nu pornește. Control copiat pe alt TLS exporter sau inversat ca rol: MAC invalid.
- Test de adaptor TLS real: ambele noduri obțin același B_conn și E_control cu etichetele/contextul §8.2; schimbarea etichetei/contextului schimbă rezultatul. Publicarea B_conn nu oferă E_control sau auth_A/auth_B. Niciun apel de derivare a cheilor nu folosește eticheta EXPORTER-Channel-Binding. Vectorii sintetici incluși nu înlocuiesc acest test.
- Termene independente pentru mTLS, WaitInit, PreparingInit, tranzacție, frame parțial și recuperare RX: fragmentele sau record-urile invalide nu le extind; rezultatele worker-ului întârziat după Closed sunt eliminate. Cozile bounded aplică backpressure fără a rezerva secvențe duplicate sau a depăși bugetul.
- Compromiterea simulată a T[g] permite derivarea viitorului ratchet; testul demonstrează limitarea. Full rekey folosește RNG nou, fără dependență de T[g]. Acest test nu este o demonstrație PCS.
- Pentru zeroizare folosiți un buffer de test inspectabil înainte de dealocare, verificați cleanup pe erori și auditați copiile; citirea memoriei deja eliberate pentru „a verifica zeroize” este interzisă.

### 16.5. Robusteză și verificări Rust

- Parser fuzzed cu dimensiuni limitate: fără panică, overflow, alocări nebounded sau bucle nebounded. Fuzz pentru evenimentele mașinii de stări, nu doar pentru codec.
- `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --locked`, teste și în release. Miri/sanitizers unde se aplică; analiza dependențelor și a codului unsafe separat.
- Analiză de timing/assembly pe platformele țintă pentru decapsulare, comparații și selecție; un test de timp singur nu demonstrează execuție constant-time.
- Benchmark pentru KeyGen, encapsulare, decapsulare, memorie maximă (active+pending), randament AES și pauza rekey. Publicați hardware-ul și configurația, nu reutilizați latența din demonstrator ca promisiune.

Acceptarea funcțională cere toate testele relevante trecute, fixture-uri versionate, un demo reproductibil și niciun secret în loguri. Acceptarea criptografică este un prag separat: evaluare LWE cu parametrii reali și distribuția reală, analiza eșecurilor și FO, analiza combinerului și a mașinii de stări, audit independent și examinarea canalelor laterale. Un demo care funcționează nu trece automat acest al doilea prag.

## 17. Ce se corectează explicit din PDF și cod

| Afirmație/comportament inițial | Interpretarea corectă în v2 |
|---|---|
| „FO blochează complet AI”, informație mutuală zero | FO urmărește rezistența la anumite atacuri CCA, sub ipoteze; nu oprește universal AI și canalele laterale |
| q modular face imposibilă analiza cu gradienți | Nu este un argument de securitate; algoritmii de atac nu sunt limitați la gradienți |
| CBD12 și 640 echivalează cu FrodoKEM-640 | Parametrii, distribuția, k, codificarea și construcția diferă |
| LWE propriu „IND-CCA2” în comentarii | Revendicare nevalidată pentru această construcție |
| Padding 512 ascunde orice lungime și moment | Ascunde numai lungimea din interiorul aceleiași clase de blocuri; timing-ul rămâne observabil |
| Rotația simplă repară compromiterea | Cine cunoaște T actual poate calcula viitorul simetric |
| Seed/cheie derivată prin scrypt pentru A | Seed public aleatoriu proaspăt; HKDF pentru secretele de sesiune |
| Nonce aleatoriu, AES key derivată per nonce, HashSet nelimitat | Chei/IV-uri direcționale, seq determinist, stare replay bounded |
| Pachet invalid „otrăvește” A și șterge chain_key | Drop/limitare abuz; retragere doar la tranziție validă sau cleanup la închidere |
| `assert_eq!` local între secrete demonstrează autentificarea | Confirmări MAC pe transcript, noduri separate și autentificare TLS |
| `zeroize` șterge fizic tot secretul | Ștergere best-effort a bufferelor controlate, cu limite explicite |

Nu sunt în scop: server central, Merkle tree, audit distribuit, firewall, detectarea malware/AI, recuperare endpoint, mesagerie offline, grupuri sau multi-device. Un protocol de chei nu poate autoriza singur operațiunile de business și nu elimină malware-ul.

## 18. Referințe tehnice și instrucțiuni finale pentru implementator

Sursele externe descriu primitive și mecanisme standard; **nu validează AHPQ**:

- [RFC 7748 — X25519 și vectori](https://www.rfc-editor.org/rfc/rfc7748), pentru primitive, decodare și verificarea all-zero.
- [RFC 5869 — HKDF](https://www.rfc-editor.org/rfc/rfc5869), pentru Extract/Expand; etichetele AHPQ din acest document sunt proprii.
- [NIST SP 800-38D — GCM](https://csrc.nist.gov/pubs/sp/800/38/d/final), pentru AEAD și necesitatea unicității nonce-ului; bugetele de laborator de mai sus sunt decizii AHPQ.
- [RFC 9846 — TLS 1.3, §7.5 Exporters](https://www.rfc-editor.org/rfc/rfc9846.html#section-7.5), pentru cele două apeluri TLS-Exporter dedicate. Înlocuiește RFC 8446; AHPQ nu copiază wire format-ul sau schedule-ul TLS în mesajele sale interioare.
- [RFC 9266 — §4 Security Considerations](https://www.rfc-editor.org/rfc/rfc9266.html#section-4), pentru interdicția utilizării channel binding-ului standard drept cheie secretă; profilul revizuit nu folosește eticheta sa rezervată.
- [Documentație x25519-dalek](https://docs.rs/x25519-dalek/latest/x25519_dalek/), punct de pornire pentru alegerea bibliotecii; verificați documentația versiunii fixate la implementare.

Ordinea recomandată a implementării: codec și primitive cu fixture-uri → matematică LWE/KEM de referință → schedule și confirmare → record-uri → ratchet → autentificare/transport → full rekey și retragere → teste de avarie și benchmark.

Implementatorul TREBUIE să păstreze parametrii și octeții de aici, să documenteze orice abatere într-o suită nouă, să nu afirme proprietăți nedemonstrate și să livreze rezultatele testelor alături de cod. Dacă o cerință se dovedește contradictorie, aceasta trebuie raportată și corectată explicit înaintea unei implementări incompatibile. Nu transformați o presupunere criptografică într-o garanție de produs.
