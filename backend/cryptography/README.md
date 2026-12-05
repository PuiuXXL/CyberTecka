# backend/cryptography — implementarea AHPQ2-LAB-2

Implementarea Rust a profilului **`AHPQ2-LAB-2`** (suite = 2) descris în [README-ul de la rădăcina proiectului](../../README.md): LWE 640×640 + FO, X25519 efemer, combinare HKDF-SHA-384, record-uri AES-256-GCM, ratchet simetric direcțional, Full Hybrid Rekey în șase mesaje și Matrix Ruin v2, totul în interiorul unui canal TLS 1.3 cu autentificare mutuală.

> **Experimental.** Parametrii LWE proprii, construcția FO și combinarea hibridă nu au analiză criptografică independentă. Testele de aici arată că implementarea respectă specificația octet cu octet, nu că protocolul este sigur. Nu revendicăm IND-CCA2, 256 de biți de securitate sau rezistență cuantică certificată.

## Structura

Două crate-uri, separate după responsabilitate: nucleul nu face I/O, iar transportul nu face criptografie proprie. Ele fac parte din workspace-ul Cargo unic din `backend/` (`backend/Cargo.toml`, `backend/Cargo.lock`), împreună cu serviciile MVP din `backend/crates/` (vezi `backend/README.md`).

```text
backend/cryptography/
├── crates/
│   ├── ahpq/                      nucleul criptografic, sans-IO (fără rețea, fără tokio)
│   │   ├── src/
│   │   │   ├── params.rs          constante normative (§3)
│   │   │   ├── types.rs           Role, Direction, Op, Step, RecordType, Padding
│   │   │   ├── codec.rs           BE/LE explicite, LP, parsare bounded
│   │   │   ├── frame.rs           BE32(frame_len) || class || payload (§8.1)
│   │   │   ├── rng.rs  clock.rs   CSPRNG OS / ceas monoton (injectabile doar în teste)
│   │   │   ├── secret.rs          Secret<N>: fără Clone/Debug, zeroize la drop, ct_eq/ct_select
│   │   │   ├── primitives.rs      adaptoare SHA-3/SHAKE/SHA-2/HMAC/HKDF (RustCrypto)
│   │   │   ├── error.rs
│   │   │   ├── lattice/           etapele 3–7
│   │   │   │   ├── matrix.rs      Z_q, q = 2^15, dimensiuni verificate
│   │   │   │   ├── noise.rs       CBD12 exact, un octet per bit
│   │   │   │   ├── lwe.rs         A din SHAKE256, KeyGen, EncryptDet, Decode
│   │   │   │   └── kem.rs         FO + respingere implicită (D3: H(seed_A || B))
│   │   │   ├── handshake/         etapele 1, 8, 9
│   │   │   │   ├── auth.rs        id = SHA-256(leaf), exporteri dedicați, auth_A/auth_B (D4)
│   │   │   │   ├── classical.rs   X25519 efemer + verificare all-zero în timp constant
│   │   │   │   ├── control.rs     envelope de control + HMAC legat de TLS (§8.3)
│   │   │   │   ├── transcript.rs  TH
│   │   │   │   ├── kdf.rs         IKM, PRK, Expand, T/F/C, K/IV, update
│   │   │   │   └── confirm.rs     finished_A/B, commit_A, ack_B
│   │   │   ├── channel/           etapele 10–11
│   │   │   │   ├── record.rs      header 66 B, padding, AAD, nonce, AES-256-GCM
│   │   │   │   ├── traffic.rs     TX/RX, secvențe, bugete per cheie
│   │   │   │   └── ratchet.rs     KEY_UPDATE direcțional
│   │   │   └── protocol/          etapele 12–14
│   │   │       ├── rekey.rs       tranzacția în 6 mesaje (stări care se consumă)
│   │   │       ├── epoch.rs       ActiveEpoch
│   │   │       ├── retirement.rs  Matrix Ruin v2: retire_old_epoch(old, confirmed_new)
│   │   │       ├── config.rs      SessionConfig (termene ≤ 10 s, bugete ≤ profil)
│   │   │       └── session.rs     mașina de stări (§14)
│   │   ├── tests/                 vectori, replay, ratchet, rekey, injectare de erori, fuzz determinist
│   │   │   └── vectors/AHPQ2-LAB-2-vectors.json
│   │   └── benches/               lwe.rs, records.rs
│   └── ahpq-transport/            adaptorul mTLS (rustls) + driver async (tokio)
│       ├── src/
│       │   ├── tls.rs             TLS 1.3 only, fără resumption/0-RTT, pin pe identitate, exporter
│       │   ├── framing.rs         citire cu termen de 10 s pe frame, coadă de scriere de 1 MiB
│       │   ├── node.rs            driverul nodului, worker pentru INIT, connect/accept/serve
│       │   ├── limits.rs          limitarea ratei conexiunilor și a handshake-urilor
│       │   ├── pki.rs             CA și certificate de laborator (rcgen)
│       │   └── bin/demo.rs        demo cu două procese locale
│       └── tests/                 tls_auth.rs, node_integration.rs
├── tools/reference/ahpq_ref.py    referință independentă în Python + generatorul de vectori
└── fuzz/                          ținte cargo-fuzz: codec, state_events
```

Toate numele de module din README §15 există, grupate pe etape. `transport.rs` din §15 a devenit crate-ul `ahpq-transport`, iar `bin/demo.rs` stă acolo.

## Comenzi

```bash
cd backend                                   # rădăcina workspace-ului

cargo test --locked -p ahpq -p ahpq-transport            # testele criptografice (debug)
cargo test --locked -p ahpq -p ahpq-transport --release  # aceleași teste în release
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings

cargo run -p ahpq-transport --bin ahpq-demo  # demo: două procese, mTLS, mesaje, ratchet, rekey
cargo bench -p ahpq                          # benchmark LWE/KEM, pauza de rekey, AES-GCM

python3 -I cryptography/tools/reference/ahpq_ref.py --out cryptography/crates/ahpq/tests/vectors/AHPQ2-LAB-2-vectors.json
(cd cryptography/fuzz && cargo +nightly fuzz run codec)  # necesită `cargo install cargo-fuzz` și nightly
```

Demo-ul pe procese separate:

```bash
cargo run -p ahpq-transport --bin ahpq-demo -- gen-certs /tmp/ahpq-certs
cargo run -p ahpq-transport --bin ahpq-demo -- bob   --listen 127.0.0.1:4433 --certs /tmp/ahpq-certs
cargo run -p ahpq-transport --bin ahpq-demo -- alice --connect 127.0.0.1:4433 --certs /tmp/ahpq-certs --messages 20 --padding 512
```

## Utilizare

```rust
// Alice (client TLS, singurul inițiator de epoci)
let mut node = ahpq_transport::connect_alice(addr, &tls_settings, SessionConfig::default()).await?;
node.send(b"salut".to_vec()).await?;                 // coadă bounded, backpressure
while let Some(ev) = node.next_event().await { /* Application, EpochActivated, ... */ }
node.request_rekey().await?;                         // Full Hybrid Rekey la cerere
node.close().await;                                  // CLOSE + close_notify
```

`ahpq::Session` se poate folosi și direct, fără rețea: `handle_frame`, `on_timer`, `send_application`, `begin_init`/`finish_init`, `poll_transmit`, `poll_event`. Testele de integrare ale nucleului rulează așa două sesiuni separate.

## Ce s-a verificat

**Vectori.** Fișierul `AHPQ2-LAB-2-vectors.json`, la care README-ul face referire, lipsea, așa că a fost reconstruit:

1. Implementarea Rust reproduce toate cele 8 valori compacte din §16.0: SHA3(A), SHA3(pk), SHA3(ct), K_LWE, TH, PRK, K[A→B,0], IV[A→B,0].
2. O referință Python independentă (`tools/reference/ahpq_ref.py`) le reproduce și ea. Folosește `hashlib`/`hmac`, iar HKDF, X25519 (RFC 7748) și AES-256-GCM sunt scrise de la zero. Produsele matriceale sunt calculate cu NumPy și verificate scalar.
3. Record-urile AES-GCM, X25519, PRK și T[A→B,0] din JSON au fost decriptate sau recalculate separat cu Node/OpenSSL.
4. Testul `fixture_vectors.rs` compară implementarea Rust octet cu octet cu JSON-ul complet: pk, ct, cazul negativ, exporteri, auth_A/B, E1/E2, TH, PRK, T/F/C, K/IV, cele 6 frame-uri de control și record-urile, inclusiv cel cu padding = 512.

Formatul JSON este definit aici, nu cel al fișierului original, care lipsea. Cheile din el sunt publice și sunt doar pentru teste.

**Teste.** 111 teste, toate trecute în debug și în release:

| Fișier | Ce acoperă (README §16) |
|---|---|
| `src/**` (29) | primitive, RFC 7748, RFC 4231, codec, matrice, CBD12, decodare, X25519 low-order |
| `kem_vectors.rs` (11) | vectori compacți, referință independentă pentru matrice/sampler, varianta u16 wrapping, identitatea W, praguri, ordinea biților, respingere implicită, legarea de seed_A, 48 de roundtrip-uri, erori de parsare |
| `fixture_vectors.rs` (4) | comparație completă cu JSON-ul |
| `record_replay.rs` (13) | padding 0/512 la limite, fiecare câmp AAD, replay, secvență prea mare, termenul RX, 32 de respingeri, plaintext autentic invalid, unicitatea (cheie, nonce) |
| `ratchet_flow.rs` (9) | KEY_UPDATE urmat de aplicație, update-uri simultane, duplicate, salt de generație, epuizare u32::MAX (Alice face rekey, Bob închide), bugete, timer, compromiterea T[g] |
| `rekey_flow.rs` (16) | cele 6 mesaje, ciclul complet, retragerea epocii, barierele, cursa obligatorie, CLOSE vechi, prioritatea timerelor, controale forjate (transaction_id, e+2, downgrade de suită, session_id, rol inversat, alt exporter) |
| `fault_injection.rs` (9) | oprire după fiecare mesaj, la inițializare și la rekey, fără rollback; MAC alterat la fiecare pas; toate termenele; rezultat de worker întârziat sau învechit |
| `codec_negative.rs` (5) | fuzz determinist pe parsere și pe evenimentele mașinii de stări |
| `tls_auth.rs` (6) | mTLS cu handshake complet de fiecare dată, CA necunoscut, certificat expirat, nod valid dar neautorizat, client fără certificat, exporteri dedicați |
| `node_integration.rs` (9) | două noduri pe mTLS real: trafic → ratchet → rekey → trafic → CLOSE; padding; termene de frame; EOF; coada de 1 MiB; limitatorul; `serve_bob`; demo-ul în două procese |

**Calitate.** `cargo fmt --check` și `cargo clippy --all-targets -D warnings` trec pe workspace și pe crate-ul de fuzz. Ambele crate-uri au `#![forbid(unsafe_code)]`.

**Benchmark.** Măsurat pe Intel i5-1135G7 cu Linux x86_64, în release, cu un singur fir:

| Operație | Timp |
|---|---|
| expand A (SHAKE256, 800 KiB) | ~3,2 ms |
| KeyGen | ~7,2 ms |
| Encapsulare | ~4,2 ms |
| Decapsulare | ~4,1 ms |
| Full Hybrid Rekey (ambele noduri, în memorie) | ~19,5 ms |
| Memorie rezidentă maximă (ambele noduri) | ~6 MiB |
| AES-GCM prin sesiune, la 16 KiB | ~690 MiB/s |

Sunt cifre de laborator, nu promisiuni.

În demo, TLS negociază `TLS13_AES_256_GCM_SHA384` cu grupul hibrid `X25519MLKEM768` (aws-lc-rs). Componenta LWE proprie rămâne separată și nu este înlocuită de grupul TLS.

## Decizii de implementare

- **Sans-IO.** `Session` nu face I/O și primește ceasul și RNG-ul ca dependențe. În producție folosește `OsRandom` (getrandom) și `SystemClock`; RNG-ul determinist apare doar în teste.
- **Stările pending dețin secretele lor.** Fiecare pas al tranzacției consumă starea anterioară. `ConfirmedEpoch` se poate obține doar din ultimul pas valid, iar `retire_old_epoch` este singura cale de a schimba epoca: nu există `set_epoch`.
- **Orice eroare fatală închide sesiunea.** Se șterg epoca activă, starea pending și cheile de control. Nu se trimite nimic sub chei vechi și nu există rollback.
- **Pinning.** TLS verifică lanțul până la CA, apoi pin-ul identității pereche (SHA-256 al certificatului leaf). Un certificat valid al altui nod este refuzat chiar în handshake.
- **Worker pentru INIT.** KeyGen rulează în `spawn_blocking`, fără acces la starea de trafic. Rezultatul este acceptat doar pentru `transaction_id`-ul încă pending.
- **Cârlige de test.** Feature-ul `test-hooks` permite forțarea generației sau a bugetului și compromiterea simulată a lui T[g]. Este activat doar pentru teste și fuzz.
- **A nu se păstrează în `ActiveEpoch`.** E publică și nu mai e necesară după tranzacție.
- **Timere în demo.** Demo-ul folosește ratchet la 1,5 s și rekey la 4 s ca rotațiile să se vadă repede. Valorile implicite rămân 5 s și 60 s.

## Ce NU s-a făcut (pragul de „acceptare criptografică”)

- nu există analiză LWE pentru parametrii și distribuția reală, nici analiză a probabilității de eșec, a FO, a combiner-ului sau a mașinii de stări;
- nu s-a făcut audit independent și nici examinarea canalelor laterale;
- nu s-a făcut analiză de timing sau de assembly. Comparațiile și selecțiile folosesc `subtle`, dar asta nu demonstrează execuție constant-time;
- țintele cargo-fuzz sunt scrise și compilează, dar nu au fost rulate (necesită nightly). Miri și sanitizerele nu au fost rulate;
- zeroizarea e best-effort: se șterg bufferele controlate, nu și copiile din registre, swap sau dump-uri.
