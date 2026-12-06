# frontend — consola de prezentare

Un singur ecran (Overview) peste laboratorul real din [`../backend`](../backend/README.md): topologia rămâne vizibilă, iar inspectorul din dreapta explică elementul selectat. Stack: React, TypeScript, Vite, Tailwind, React Flow, Motion, Zustand.

## Pornire

```bash
cd ../backend && ./scripts/demo-up.sh     # laboratorul: PostgreSQL, 2 noduri, 3 agenți neconectați, resursa
cd ../frontend && npm install && npm run dev   # http://127.0.0.1:5173
```

La pornire endpoint-urile nu au nicio legătură cu Security Nodes. Click pe un endpoint → **Connect**: agentul deschide mTLS 1.3, nodul verifică allowlist-ul în PostgreSQL, apoi rulează handshake-ul AHPQ în șase mesaje și nodul acordă lease-ul. Harta și panoul redau pas cu pas exact ce a înregistrat nodul (momente, suita și grupul TLS, identitatea, mesajele). **Disconnect** / **Disconnect all** închid sesiunile și readuc agenții în standby.

Panoul unui endpoint are două file. **Connection**: pașii conectării și istoricul (click pe un rând îl redă pe hartă). **Integrity**: arborele Merkle al directorului monitorizat, recalculat în browser din manifestul agentului și comparat cu baseline-ul aprobat (drumul de la o frunză schimbată la rădăcină apare cu roșu), plus răspunsul la incident pas cu pas: detectat → izolat → restaurare → sesiune nouă → remediat → reintegrare. Numai pasul curent are buton; nodul poate refuza orice cerere. **Try resource** face `GET /protected` cu certificatul dispozitivului; decizia apare pe hartă ca o linie temporară spre resursa protejată.

În **Integrity**, selectorul **Files / Hardware** afișează arborele ales, urmat de analizele și probele corespunzătoare: fișiere pentru directorul monitorizat, respectiv stick-uri USB pentru inventarul hardware. Implicit se deschide Files. O analiză nouă deschide categoria corespunzătoare, apoi poți comuta manual; răspunsul la incidente rămâne vizibil în ambele categorii.

**Severitate și izolare.** Probele de fișiere sunt grupate în Clean / Suspicious / Malicious. Agentul izolează preventiv și fișierele suspecte, păstrând verdictul. „File findings” separă verdictul de locația fișierului și arată motivele detecției și rezultatul izolării raportat de agent. Galbenul se propagă până la rădăcină pentru fișiere noi suspecte; roșul indică detecții malițioase sau modificarea fișierelor aprobate. Zona „Access blocked” include endpointurile suspicious, quarantined și recovering, cu culoarea severității lor. Pe hartă, un astfel de endpoint e legat numai de „Access blocked”: canalul de administrare spre nod poate rămâne conectat, dar nu se mai desenează (doar un handshake în curs, de exemplu sesiunea nouă din Repair). Linia spre nod revine la reintegrare. Cardul nodului numără doar sesiunile desenate; canalul unui endpoint blocat apare în tooltip. Resursa decide numai la cerere, așa că o decizie dată înainte ca starea să se schimbe (de exemplu „granted” înainte de carantină) nu mai apare pe card sau în panoul endpoint-ului, iar în panoul resursei e marcată „outdated” până la o probă nouă. După izolarea unui fișier nou suspect, un baseline intact este verificat fără a impune restaurarea completă; precondițiile nodului pentru reintegrare rămân obligatorii.

**Connection: explicațiile criptării.** Fiecare pas are „How this works”, iar cele șase mesaje AHPQ pot fi selectate pentru a vedea ce transportă și de ce. „Explore encryption” este un dropdown în același panou. Arată primul pas, apoi fiecare apăsare pe **Next** adaugă următorul pas dedesubt, păstrându-i pe cei anteriori: certificate/TLS și admitere → INIT → RESPONSE → derivarea locală a cheilor → confirmări → commit și ACK → primul mesaj criptat. Fiecare pas arată cine trimite, cine primește și o explicație scurtă. **Start again** reia parcursul.

Parcursul include un exemplu concret: `Hello, Security Node!` așteaptă încheierea handshake-ului, apoi este criptat și recuperat. Pașii arată seed-ul, prefixul matricei LWE, cheile publice X25519, răspunsul LWE, secretele de test, cheile direcționale și valorile de confirmare. Valorile handshake-ului provin din `tests/fixtures/handshake-example.json`, generat cu referința backend `ahpq_ref.py` și un seed aleator de 32 de octeți, apoi păstrat pentru reproducibilitate. Nu sunt calculate de browser și nu aparțin sesiunii active. Valorile lungi sunt prescurtate, iar trecerea cu mouse-ul peste ele arată hex-ul complet disponibil (pentru matrici se păstrează numai prefixul indicat).

După handshake, browserul calculează efectiv un record AES-256-GCM folosind cheia simetrică de test publicată, header-ul AHPQ autentificat, nonce-ul pentru secvența 0 și lungimea mesajului. Ultimii doi pași arată textul inițial, ciphertext-ul, tag-ul și textul recuperat după verificare. Testele compară un record generat cu vectorul backend octet cu octet. Exemplul folosește un payload text simplu, fără envelope-ul `security-common` și fără TLS în browser. Cheile și nonce-ul sunt fixe, publice și exclusiv pentru exemplu; nu se folosesc pentru date reale. Parcursul funcționează și fără conexiune activă și nu trimite mesaje laboratorului.

Consola merge numai prin `npm run dev` sau `npm run preview`, ca același utilizator OS care a pornit laboratorul: puntea este un plugin Vite care vorbește cu socket-urile Unix (0600) ale nodurilor și agenților.

```bash
npm run typecheck   # tsc -b
npm test            # vitest: validarea acțiunilor, gărzile punții, tranzacțiile AHPQ, Merkle, maparea stării
npm run build
```

## De unde vin datele

| Canal | Ce aduce |
|---|---|
| `GET /api/live/status` (la 1,5 s) | starea curentă; sincronizare inițială și recuperare |
| `GET /api/live/stream` (SSE) | jurnalul de audit și telemetria reală a nodurilor, cu reluare de la cursor |
| `GET /api/live/detail?device=` | conexiune, baseline cu manifest, incidente, restaurare, manifestul observat de agent |
| `POST /api/live/action` | o acțiune de laborator din lista închisă (`server/actions.ts`) |

Fiecare lucru afișat spune de unde îl știm: **Observed** (înregistrat de un proces al laboratorului), **Inferred** (dedus de consolă din două citiri de stare, de exemplu un nod care nu mai răspunde), **Presenter** (cererea făcută din consolă și răspunsul primit) sau **Explanation** (text educațional). O valoare neraportată apare ca „not reported”, niciodată ca zero. Nu există simulare: sursa de date este mereu laboratorul real.

Schimbul în șase mesaje este redat pas cu pas din ce a înregistrat nodul (nume, direcție, dimensiune, moment). Redarea este o animație explicativă peste date reale; pauza și viteza afectează numai explicațiile, nu laboratorul. Arborele Merkle este recalculat în browser din manifestul real și comparat cu rădăcina raportată de agent.

## Acțiuni din consolă

Citirile cer aceeași origine pe o adresă locală. Acțiunile cer în plus token-ul sesiunii (generat la pornirea serverului, livrat numai aceleiași origini), JSON și o țintă din `backend/config/demo/lab.json`. Nu există execuție de comenzi arbitrare și nu se acceptă căi de fișiere: fiecare acțiune se traduce într-o operație administrativă existentă sau într-o etapă fixă a `securityctl lab` / `scripts/lab-proc.sh`.

Connect, disconnect, disconnect all, reset lab, repair problem, injectarea unei probe de fișier, conectarea și scoaterea unui stick simulat, sesiune nouă, Full Hybrid Rekey, probă de acces, modificarea unui fișier, fișier neașteptat, fixture USB, verificare URL, snapshot, restaurare, remedierea incidentelor, reintegrare, oprirea și pornirea unui nod, restaurare întreruptă (armare și repornirea agentului). Reintegrarea nu se aprobă niciodată automat; revocarea nu este disponibilă din consolă.

**Simulate** (fila Integrity) oferă probe inerte: un fișier normal (raport CSV, notițe), unul malițios (EICAR, script deghizat ca PDF, binar mascat ca CSV) și modificarea unui fișier protejat. Agentul analizează fișierul în câteva milisecunde. Secțiunea **Change analysis** redă apoi raționamentul lui, pas cu pas, din urma reală a scanării: schimbarea văzută → hash-ul conținutului și frunza → arborele reconstruit nivel cu nivel (nodurile recalculate sunt evidențiate) → rădăcina nouă comparată cu cea anterioară și cu baseline-ul aprobat → diferența, fișier cu fișier → verificările OWASP, reputația hash-ului și regulile YARA, una câte una → verdictul cu tehnicile MITRE ATT&CK → izolarea pe agent (arborele revine la rădăcina anterioară) → raportul către nod → decizia nodului.

Cât rulează redarea, harta arată endpoint-ul „Analysing…” și păstrează starea de dinainte. Starea reală apare la pasul de decizie. Laboratorul nu așteaptă: numai explicația e încetinită. Redarea are pauză, „Skip” și „Replay”, iar schimbările anterioare se pot alege din listă. Explicațiile și sursa fiecărei reguli stau în tooltip. În arborele Merkle, un fișier nou și curat apare punctat, nu ca alertă.

**Fișiere curate.** Un fișier nou analizat `clean` apare în redare cu un pas în plus: nodul primește snapshot-ul, îl verifică și aprobă automat o versiune nouă de baseline („Baseline v3 approved by policy”). Arborele redevine verde.

**USB.** Tot în „Simulate”, „Normal stick” (stick-ul companiei, unul necunoscut) și „Malicious stick” (infectat, BadUSB) simulează conectarea unui stick. Secțiunea **Hardware inventory** arată arborele Merkle al dispozitivelor conectate, cu „Eject”. Redarea „Hardware change analysis” urmează pașii: dispozitivul conectat → identificatorii și frunza lui → arborele conținutului → arborele inventarului reconstruit → rădăcinile comparate (plus memoria ultimei vederi) → verificările dispozitivului → fișierele, una câte una → verdictul → decizia nodului.

**Repair problem.** Butonul din antetul „Incident response” rulează `securityctl lab repair`. Pașii avansează pe ecran pe măsură ce nodul îi înregistrează; dacă nodul refuză un pas, rezultatul spune unde și de ce.

**Reset lab** (bara de sus) cere confirmarea la al doilea click și rulează etapa fixă `scripts/lab-proc.sh reset`. Rezultatul: toți agenții neconectați, cu fișierele curate, coada goală și incidentele închise. Fiecare dispozitiv rămâne `pending` până la următorul Connect, când nodul verifică din nou baseline-ul aprobat.

## Prezentare

- **Guided**: fiecare operație observată este explicată pe rând în bara de jos; `Space` pauză, `→` următorul moment. Activitatea periodică (heartbeat-uri, rekey automat la 60 s) este grupată și nu mută atenția.
- **Manual**: selectezi un endpoint, un canal sau un nod și declanșezi o singură acțiune din inspector. `G` / `M` schimbă modul, `Esc` închide selecția.

## Limite afișate explicit

AHPQ este experimental și neauditat. PostgreSQL este punct unic de eșec. Carantina blochează accesul la resursa demo, nu izolează endpoint-ul de rețea. Detecția USB raportează identificatori, nu scanează conținutul. Verificarea URL clasifică un URL trimis agentului, nu interceptează browserul.
