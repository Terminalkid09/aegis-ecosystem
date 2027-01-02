# Kraken 5.0 — piano operativo verso la GA

**Stato:** piano operativo basato sulle decisioni raccolte il 2026-12-24. È la fonte di lavoro per il solo perimetro Kraken; non certifica la GA e non sostituisce i contratti o il ledger storico. Il piano Aegis resta separato in [`AEGIS_5.0_ACTION_PLAN.md`](AEGIS_5.0_ACTION_PLAN.md).

> **Aggiornamento autorizzazione (2026-12-28):** Cristian ha esplicitamente autorizzato l'integrazione progressiva del lavoro verificato nel branch locale `dev` (con `main` escluso, nessun push/tag/deploy). Le istruzioni precedenti che vietavano di modificare `dev` sono superate per questo incarico; restano valide tracciabilita, verifica per ogni gruppo e rollback.

## 1. Obiettivo, vincoli e decisioni approvate

Portare Kraken a una GA verificabile per uso autonomo e per composizione opzionale con Aegis. Il prodotto deve restare utile senza Aegis e integrarsi con Aegis attraverso i contratti esistenti, senza database condivisi. La suite è un bundle opzionale, non un servizio monolitico.

Vincoli: budget monetario zero; nessun acquisto o infrastruttura presunta; macOS non è un target di supporto richiesto; nessun SLA community. Host, cluster, servizi gestiti, credenziali e firme non disponibili gratuitamente sono blocker espliciti. Nessun claim di produzione può derivare solo da test unitari, mock, configurazione Compose o prove di laboratorio.

| Decisione | Scelta approvata | Conseguenza nel piano |
|---|---|---|
| Distribuzione | Kraken standalone e `aegis-suite`; la suite deve essere preconfigurata. Aegis standalone deve poter aggiungere Kraken in seguito con un percorso guidato e semplice. | Provare pacchetti separati, bundle suite, join idempotente e separato; nessuna dipendenza Kraken obbligatoria per Aegis. |
| Scalabilità/orchestrazione | Misurare workload Kraken su Compose prima di decidere K8s/HA; Kubernetes entra solo se i risultati o un requisito di disponibilità lo giustificano. Scalabilità adeguata è requisito sia per Kraken sia per Aegis. | Creare tier e benchmark Kraken-specifici; non dichiarare ora una capacità numerica o Kraken su Kubernetes. |
| Tenancy | Un tenant/organizzazione per deployment, più utenti e ruoli; nessun claim multi-tenant. | Isolamento dei dati tra deployment; non introdurre tenant interni senza decisione e threat model separati. |
| Autenticazione | Login locale per Kraken standalone; SSO Brain→Kraken nella suite. OIDC/SAML/SCIM non promessi finché non implementati e verificati. | Provare bootstrap, revoca e mapping dei ruoli SSO; evitare promozione admin implicita non governata. |
| Autorizzazione | Ruoli distinti; gli analyst leggono i dati del deployment. Upload, cancellazione campioni, gestione sensori e azioni hanno permessi separati e audit. | Chiudere l’attuale accesso troppo ampio a job/report con matrice RBAC e test negativi. |
| Retention file analysis | Default proposti: 30 giorni per campioni, 90 per eventi/job/report; 5 GiB campioni per deployment, configurabile. Cancellazione automatica e tracciata, anche per S3. | Implementare e provare retention per categoria, quota, storage locale/S3 e comportamento di errore. |
| CAPE | Integrazione opzionale. Il progetto proverà a fornire/predisporre un ambiente KVM/VM isolato usando risorse già disponibili e senza spesa. | Se l’ambiente non è possibile o l’isolamento non è provato, CAPE resta non disponibile/non supportato in quel profilo; nessun claim di detonazione production. |
| Cockpit Aegis | Vista Aegis read-only con correlazione e drill-through; triage e operazioni nella console Kraken. | Le mutation restano nel servizio Kraken e nella sua RBAC/audit; il cockpit non duplica il workflow. |
| Backup/DR | Gate Kraken-specifico per DB, campioni/oggetti e configurazione, cifratura/retention e restore drill. Redis va classificato come ricostruibile o da includere. HA multi-host è gate separato. | Non ereditare il backup Aegis come prova Kraken; definire RPO/RTO misurati oppure non dichiararli. |

### 1.1 Architettura del prodotto: due aree, un workflow coerente

Kraken è un solo prodotto con due aree attivabili e governabili separatamente, non due prodotti scollegati né un contenitore indistinto di feature (decisione di prodotto 2026-12-30):

1. **Deception / Honeypot:** sensori e servizi esposti intenzionalmente per raccogliere interazioni. Comprende emulatori di protocollo (SSH/HTTP/FTP/Telnet/SMB), container honespot isolati (incluso il desktop RDP) e, quando disponibile, il profilo VM high-interaction. La direzione approvata è high-interaction: visibilità fedele della sessione e delle azioni osservate, con isolamento verificato; non si spaccia un banner/port trap per un host completo né un container per una VM.
2. **Analysis:** pipeline di triage statico e analisi dinamica di file/artefatti. “Sensori” raccolgono eventi; i motori/provider di analisi elaborano campioni. Il triage statico resta bounded e non è antivirus; la detonazione dinamica è un profilo opzionale, non dipende da Aegis e non parte senza policy/risorse.

Il Lab/cyber-range **non** è una terza area di prodotto, non è un’area autonoma di navigazione e non è un claim GA. K4b (cyber-range multi-host, scenari red/blue, scoring) è fuori dallo scope GA: non viene sviluppato ulteriormente e l’ex simulazione in-process non va presentata come cyber-range professionale.

Le due aree condividono identità/RBAC, audit, provenienza, archiviazione e retention delle evidenze e un vocabolario investigativo coerente. Le viste e le prove restano specifiche per area; non duplicare le console né fondere i lifecycle. Ogni alert distingue severità motivata e confidenza, fatti/inferenze/ignoto e collega la spiegazione alle prove; i riepiloghi automatici sono ausili non autorevoli. L’integrazione Aegis è opzionale, usa contratti versionati/outbox/SSO e non crea un database condiviso.

**Controllo dello scope:** ogni feature deve migliorare almeno uno dei flussi Deception→indagine oppure Analysis→verdetto/provenienza; deve riusare identità, evidenze e audit comuni. Non aggiungere capacità scollegate senza outcome, owner, acceptance e costo operativo misurabile. Le primitive di runtime, provisioning e contenimento condivise tra Deception e Analysis sono infrastruttura interna Kraken, non un prodotto Lab: includono preflight VM (`vm_preflight.py`), policy sandbox (`sandbox_policy.py`), client broker (`docker_manager.py`), scenario dei sensori (`scenario.py`) e proxy Docker allowlist. Il runtime di detonazione file resta della corsia Analysis.

## 2. Baseline verificata e limiti da chiudere

Ricognizione statica read-only sul branch locale `5.0/integration-w3-w4`, HEAD `532eda333aa5800a2814e0b395e6f74494ecaf3c`, il 2026-12-24. Non sono stati eseguiti test, stack, browser o chiamate di rete durante questa ricognizione. I risultati storici citati sotto sono contesto, non pass sul candidato GA.

- **Confini e pacchetti:** [`ARCHITECTURE.md`](ARCHITECTURE.md), [`PACKAGING.md`](PACKAGING.md) e i README dei pacchetti descrivono `aegis`, `kraken` e `aegis-suite` separati. Kraken ha DB, Redis, sensori e broker propri. Il canale Kraken→Aegis è outbox HTTP firmato HMAC; l’accesso Aegis→Kraken è SSO/UI delegata. Il meccanismo di wiring suite esiste. Build dello stesso commit, join successivo e lifecycle integrato devono comunque essere provati sul candidato.
- **Carico:** [`benchmarks/5.0/consumption.md`](benchmarks/5.0/consumption.md) registra campioni Kraken idle di circa 172 MiB e attivazione dei componenti opzionali (sensori/RDP/broker; etichetta storica `lab`) intorno a 444 MiB, misurati sul laptop di sviluppo. Il limite dichiarato per i sandbox arriva a 20 istanze, ma non è un risultato di throughput. Lo soak da 20 agenti aveva componenti Kraken opzionali spenti. Nessun benchmark di carico Kraken stabilisce eventi/s, sessioni, limiti di latenza o capacità sostenibile.
- **Architettura di esecuzione:** Compose usa un core Kraken e un runner sensori; `KRAKEN_WORKERS` ha default 1. Il pool DB per worker è 10 connessioni più 20 overflow. API, analisi file, retention e outbox hanno processi/task in-process: prima di aggiungere repliche occorre definire ownership, leader/lease o job queue per evitare doppia esecuzione e migrazioni concorrenti.
- **Retention e campioni:** il codice documenta retention di eventi e file in `MALWARE_DIR`. File analysis usa `FILE_ANALYSIS_STORAGE_DIR` o `DATA_DIR/samples`; il ciclo analizzato non dimostra eliminazione automatica per età/quota di `AnalysisJob` e degli oggetti file-analysis locali/S3. La policy approvata deve coprire entrambi i percorsi.
- **Sicurezza e accesso:** la security review Kraken chiude i finding nel suo scope specifico e registra i controlli di esposizione loopback, escaping report, controller e broker. Non è una certificazione dell’intero servizio. Staticamente, jobs e reports risultano leggibili dagli utenti autenticati senza ownership per oggetto; modello ruoli/tenant è limitato. La revisione GA deve includere privilegi, SSO role mapping, cookie/CSRF, autorizzazioni object-level e storage dei campioni.
- **Analisi:** il motore statico Kraken estrae indicatori e stringhe bounded; le Sigma prodotte sono candidate sperimentali. Non è un antivirus. CAPE è esterno. La prova live documentata del 20 dicembre è un test di laboratorio con Windows 11 e campioni benigni, non una prova di malware reale né di isolamento production.
- **Lab:** il native lab in-process è stato rimosso dal backend il 2026-12-30 (decisione di prodotto: due sole aree, Deception e Analysis; K4b fuori GA). Restano solo lo storico `LabRun` con gli endpoint `/api/v1/ops/lab-runs`, le primitive condivise di cui sopra e gli handoff per UI/core. La vecchia simulazione resta documentata come storia in [`KRAKEN_LAB.md`](KRAKEN_LAB.md), non come capacità GA.
- **Sensori e UI:** il README dichiara non provata la raccolta end-to-end da un client RDP live. Il cockpit Aegis è read-only; la correlazione e il drill-through sono limitati. In Operations un errore `Promise.all` può oscurare quale pannello è fallito; i tabs hanno gap semantici/keyboard; i grafici non mostrano sempre un equivalente testuale.
- **Packaging e operations:** Kraken ha pacchetto standalone Compose e integrazione suite; il chart Kubernetes documentato copre Aegis soltanto. Restore Kraken-specifico, install/upgrade pulito Windows/Linux, avvio offline su host isolato e HA reale Kraken non sono dimostrati dalle evidenze lette.

## 3. Definition of done per task e regole di collaborazione

Ogni task deve dichiarare outcome, owner, branch/worktree, commit base, path consentiti e vietati, contratti, dipendenze, acceptance numerate, test, raw evidence, rollback e stato `pass / fail / blocked`. Il report worker non equivale ad approvazione; il coordinatore controlla diff, test, segreti e ownership.

Il modello previsto è un’istanza AI orchestratrice, che gestisce backlog/dipendenze/registro e parla con l’utente, e worker che eseguono task atomici e riportano a essa. Un worker non invia domande duplicate all’utente: l’orchestratore presenta eventuali decisioni bloccanti tramite il box interattivo e continua le corsie indipendenti. Lo slot occupato dall’orchestratore è conteggiato nel limite FreeBuff/provider; se non è disponibile spawn/handoff automatico, usare lo stesso protocollo con task in coda e handoff manuali, senza assumere funzionalità di FreeBuff non verificate.

Applicare il protocollo di autonomia, handoff e domande interattive descritto in [`AEGIS_5.0_ACTION_PLAN.md` §3](AEGIS_5.0_ACTION_PLAN.md): gli agenti lavorano senza pause di routine e continuano i task indipendenti; se una decisione blocca, sospendono solo il task dipendente. Le domande passano dal box interattivo, massimo 9 per box, con raccomandazione e alternative. L’avviso sonoro dipende dal client Manus/OS e non va simulato con beep o script.

- Massimo quattro corsie implementative attive in totale per Aegis+Kraken, non per ciascun microservizio; ridurre secondo gli slot residui dopo l’orchestratore, la capacità di review e la disponibilità di test/host. Vedi il registro e la formula in [`AEGIS_5.0_ACTION_PLAN.md` §3.3](AEGIS_5.0_ACTION_PLAN.md).
- Ogni lane lavora in worktree/branch isolato. Non modificare `main`; dal 2026-12-28 l’integrazione locale in `dev` è autorizzata solo per lavoro verificato e tracciato (senza push, tag o deploy).
- `docker-compose.yml`, migrazioni, router API, schema eventi, env condivisi, workflow release e contratti cross-service sono path seriali con coordinatore nominato.
- Cambi a API, schema, retention, outbox, SSO, environment o storage dichiarano compatibilità, consumer, ordine di rollout, rollback e test.
- Nessun test mutativo su stack condiviso o host dell’utente senza autorizzazione specifica. Nessun acquisto, deploy o uso di risorse esterne implicito.

## 4. Fasi e gate Kraken GA

### Fase K0 — Re-baseline e matrice dei claim

Inventariare ogni claim Kraken e collegarlo a codice, API/UI, test, evidence raw, limite e stato (`verified`, `partial`, `not proven`, `blocked`). Riconciliare ledger e branch rispetto al commit candidato; non usare i conteggi storici come esito attuale. Separare prove locali, Compose, host pulito, host isolato e provider esterno.

**Gate:** matrice claim→implementation→test→evidence; backlog deduplicato; support matrix preliminare; nessun claim CAPE/HA/throughput senza evidence.

### Fase K1 — Sicurezza, identità e accesso ai dati

Definire RBAC, object authorization, gestione utenti standalone e SSO della suite. Rivedere in particolare il mapping del claim `admin` Brain→Kraken, bootstrap del primo admin, revoca, rotazione segreti, CSRF/cookie e accesso ai job/report/campioni. Conservare la modalità single-tenant per deployment. Rivedere nuovamente la security review sul tree congelato.

**Acceptance:** ogni ruolo ha permission matrix; utente senza permesso riceve 403 e non ottiene metadati/artefatti indiretti; SSO assertion è monouso, audience/issuer convalidati, promozione privilegiata governata e auditata; test positivi/negativi e prove browser per standalone e suite; nessun Critical/High non gestito.

### Fase K2 — Retention, object storage e cancellazione

Allineare policy fra `FILE_ANALYSIS_STORAGE_DIR`, `DATA_DIR/samples`, `MALWARE_DIR`, DB e S3. Applicare retention proposta 30 giorni campioni, 90 giorni eventi/job/report e quota iniziale 5 GiB configurabile, con metriche di quota e log audit. Proteggere l’evidenza richiesta dai record storici dei run di lab (`/ops/lab-runs`) e dai job di analysis; definire cosa succede a job in corso e upload parziali. Documentare che l’overwrite/unlink non garantisce cancellazione fisica su SSD/CoW; per S3 specificare lifecycle/versioning e limiti di delete.

**Acceptance:** test con dati appena sotto/sopra la soglia, job scaduti/non scaduti, locale/S3, quota piena, storage non disponibile, cancellazione idempotente, campione mancante e run che referenzia evidenza; la UI mostra data di scadenza e conferma cancellazione verificata; nessun sample resta fuori retention senza un errore/metriche visibili.

### Fase K3 — Affidabilità sensori, deception e pipeline eventi

Inventariare e provare protocollo per protocollo enrollment, heartbeat, versione, profilo, ultimo evento, errori e lag di ingest per SSH/HTTP/FTP/Telnet/SMB/RDP nelle modalità effettivamente implementate. Per i profili high-interaction, rendere osservabile ciò che accade dentro la sessione con timeline ordinata, peer/session identity, comandi/azioni, output simulato o reale dichiarato, artefatti e timestamp; proteggere e redigere segreti senza cancellare la prova utile. Chiudere il test end-to-end RDP live quando un client e un target isolato sono disponibili. Validare sorgente IP per Linux e dichiarare i limiti Docker Desktop/proxy. Stato e motivo di profili spenti/non raggiungibili e drop di telemetria devono essere visibili. Il cyber-range multi-host K4b è fuori dalla GA e non viene sviluppato in questa fase.

**Acceptance:** eventi di ciascun protocollo dichiarato arrivano con peer/sessione e provenance; sessioni e artefatti sono ricostruibili; errori, drop e ritardo sono misurati; profili simulati distinti da quelli high-interaction; nessun payload ostile viene eseguito sul processo/API Kraken. Il profilo ad alta interazione è supportato solo sui target che superano i test di isolamento K3b.

### Fase K3b — Runtime VM gestito, pronto all’uso e resource-aware

Kraken deve rendere semplice l’uso senza chiedere all’operatore di costruire a mano ogni VM: wizard di preflight e provisioning guidato, profili/immagini gratuite dove legalmente possibile, lifecycle automatico, snapshot pulito, reset e diagnostica. L’utente non deve acquistare componenti; deve però disporre di hardware, permessi e hypervisor compatibili. Il support matrix include solo runtime/hypervisor provati. Per guest con licenza (ad esempio Windows), l’operatore fornisce media/diritti; non si redistribuiscono immagini non autorizzate. Nessuna VM è sempre accesa per default.

Deception high-interaction e detonazione dinamica condividono l’orchestrazione e il preflight, ma non identità, reti o snapshot guest: pool/profili distinti, VM disposable per sessione o policy equivalente verificata, egress negato per default, rete di controllo/telemetria separata, niente cartelle/clipboard/USB/credential sharing, TTL e ripristino dello stato pulito. Container/emulatori sono ammessi solo per profili a rischio più basso, mai dichiarati equivalenti alla boundary VM. Un profilo non disponibile resta esplicitamente disabilitato/non supportato, senza fallback silenzioso.

**Acceptance:** setup guidato e idempotente su ogni host supportato; preflight di virtualizzazione, permessi, risorse, storage e rete; prove negative di accesso a host/LAN/Internet e di escape; telemetria osservabile senza aprire un canale di comando al guest; limiti configurabili di CPU/RAM/disk, VM/run concorrenti, code, timeout e TTL; stop, cleanup e snapshot reset verificati; modalità statica/leggera continua a funzionare quando il runtime VM manca. Benchmark dell’overhead idle/on-demand e dell’arresto automatico.

### Fase K4 — Analysis: triage statico e analisi dinamica opzionale

Migliorare il triage statico esistente con risultati leggibili e riproducibili: coverage di parser/formati, limiti dimensione/tempo, SHA256, indicatori estratti con offset/provenance, tool/versione, errori e campi sconosciuti espliciti. Distinguere sorgente C/C++ (`.c/.h/.cpp/.hpp`) da eseguibili PE/ELF e altri tipi: il sorgente deve avere un percorso statico testato e bounded, con struttura/construct/API/indicatori rilevanti e riferimenti a righe quando disponibili; non va compilato né eseguito automaticamente. Il campione benigno di riferimento include una calcolatrice C++ semplice: il report deve dire che il sorgente è stato analizzato e che i controlli eseguiti non hanno trovato indicatori sospetti, con coverage/limiti e confidenza espliciti, non restituire solo `unknown` e non chiamarlo “clean”/verdetto antivirus. Un risultato inconclusivo deve indicare se il formato è non supportato, l’analisi è parziale, un parser è fallito o mancano segnali sufficienti, con il passo successivo consigliato; non equiparare “nessun match” a prova di benignità. Sigma e regole generate restano candidate finché non validate su corpus etichettato con test positivi/negativi.

L’analisi dinamica usa un provider isolato (CAPE opzionale) dietro il runtime gestito K3b; definire contratto provider, hash, timeout, polling, errori, retry, cancellazione e cleanup. Static e dynamic sono distinguibili in API/UI e report; provider down o dato assente non diventano “clean”. Aegis può ricevere un report sintetico con provenienza tramite contratto/outbox e correlare indicatori, ma Kraken opera autonomamente e resta responsabile di campioni e azioni.

**Acceptance:** stato di analisi (`complete / partial / unsupported / error`) distinto dal giudizio tecnico (`indicatori osservati / nessun indicatore rilevato nei controlli dichiarati / inconclusivo`); analisi mai eseguita nel web process e sorgente mai compilato/eseguito per il triage; sample size/timeout/concorrenza bounded; risultato associato allo SHA256 corretto con tool/versione, coverage, fonti e righe/offset; errori/limiti visibili. Fixture benigno C++ calcolatrice, source malformato e casi con indicatori sintetici provano output leggibile e assenza di `unknown` opaco; test provider dinamico isolato con input benigno verifica wiring, boundary e cleanup con artifact documentati. Senza host/VM idoneo, il triage statico resta disponibile e il profilo dinamico è `not available`, senza dichiarare supporto.

### Fase K4b — Lab cyber-range multi-host red/blue (FUORI GA, ritirato)

**Decisione 2026-12-30:** K4b non è un obiettivo GA, non è un’area di prodotto né una voce di navigazione. Il backend native lab è stato rimosso (`/lab/*`, servizi `lab_*`, template topologici e test dedicati); restano solo il modello `LabRun` e `/api/v1/ops/lab-runs` come storico. Questa fase non si sviluppa ulteriormente e non ha acceptance GA; nessuna capacità di cyber-range multi-host, scoring red/blue o scenario multi-host viene dichiarata. La storia della decisione è in [`KRAKEN_LAB.md`](KRAKEN_LAB.md).

### Fase K5 — Workflow analyst e cockpit Aegis

Mantenere la console Kraken come luogo operativo per campagne, sensori, Deception, Analysis e gestione dati (due aree; il Lab/cyber-range non è una voce di navigazione). Gli alert devono essere investigabili e non confusi: riassunto leggibile, severità motivata distinta dalla confidenza, asset/entità e impatto, timeline normalizzata/fuso, sensore e salute, provenienza, evidenze raw, fatti vs inferenze vs ignoto, regole/indicatori contributori, correlazioni/dedup con link alle prove, raccomandazione e stato/esito verificato delle azioni. I riepiloghi automatici non sostituiscono i dati sorgente. Per gli esiti file analysis la UI mostra tipo file/rilevamento, stato e coverage dell’analisi, hash, fonti e limiti; `unsupported`, `partial`, errore e “nessun indicatore rilevato” non sono presentati con la stessa etichetta o badge `clean`. Migliorare stati loading/empty/error/retry per ogni pannello, errori per singola richiesta, tab semantics/keyboard, timestamp e provenance. Aggiungere tabella/descrizione accessibile per chart e drill-through dal cockpit Aegis al contesto Kraken; nessuna mutation Kraken dal cockpit Aegis.

In standalone Kraken mantiene una console completa e riconoscibile. Nella suite usa la shell/navigazione integrata, SSO e deep link con contesto preservato, senza duplicare operazioni Kraken in Aegis né fondere i dati applicativi. Il down/403 di un servizio deve degradare soltanto la sua area: l’altro microservizio continua a funzionare e a mostrare stato/errore esplicito. Menu, ruoli, timestamp, stati vuoti/errore, grafici accessibili e design dei report sono coerenti, ma le viste restano specifiche per area.

**Acceptance:** campi alert leggibili e coerenti con evidenze originali; esito C++ benigno con coverage/limiti espliciti in UI senza `unknown` opaco o claim `clean`; errori distinguibili per pannello; keyboard/tastiera e screen reader per tabs, dialog e tabelle; grafici con equivalente testuale; stati di servizio down e permesso negato distinti; drill-through conserva il contesto senza esporre sessioni o segreti; E2E su build esatto in Kraken standalone e suite, SSO reale e failure isolation dei due microservizi, senza route mock per il gate integrato.

### Fase K6 — Join, pacchetti, backup e runbook

Conservare pacchetti `aegis`, `kraken` e `aegis-suite` separati. La suite genera rete, segreti di integrazione, proxy/SSO/ingest e monitoring già configurati senza fondere DB o lifecycle. Il join successivo da Aegis standalone deve essere un comando o wizard guidato, idempotente e con preflight, rollback e spiegazione chiara dello stato; usare il wiring esistente come base, senza dare per scontato che copra ogni percorso.

Implementare backup/restore Kraken-specifici per DB, campioni/oggetti e configurazione; scegliere se Redis è ricostruibile o incluso. Gestire cifratura, chiave e retention senza salvare segreti nel bundle. Aggiungere runbook per upgrade, rollback, restore, rotazione credenziali, storage pieno, broker compromesso, decoy compromesso e CAPE non disponibile.

**Acceptance:** clean install standalone; install suite; join Aegis-first → Kraken con un percorso guidato; prova che l’integrazione resta funzionante dopo riavvio/upgrade; install/upgrade/uninstall su target puliti Windows/Linux per i pacchetti dichiarati; backup e restore da backup cifrato in ambiente disposable con verifica di righe, oggetti, permessi e health; valori RPO/RTO derivati dal drill o dichiarati non misurati.

### Fase K7 — Benchmark, capacità e decisione Kubernetes

Prima definire un workload realistico per i profili community/piccolo team e per il profilo più grande che si intende sostenere. Non trasferire a Kraken il target Aegis 100 host/5.000 eventi/s senza validazione. Misurare a livelli crescenti sensori/host, eventi/s e burst, connessioni/sessioni simultanee, deception high-interaction, VM dinamiche, file analysis, volume sample, retention e query concorrenti. Ogni run registra commit, host, CPU/RAM/disk/rete, immagini, dataset, comandi, throughput, p50/p95/p99, errori, drop, CPU/memoria, DB pool, queue e crescita storage; separare idle, profili leggeri e profili VM/range per mantenere leggero il deployment base.

**Acceptance:** benchmark ripetibile su Compose con profilo idle, steady, burst e recovery; limiti e soglie formalizzati prima del gate; nessuna coda illimitata o perdita non misurata; almeno un benchmark Kraken-on che include sensori e analisi. Solo dopo si decide se Compose single-node soddisfa il target. K8s/HA Kraken richiede ulteriore chart, shared/external DB e object storage, replica-safe migrations e background jobs, readiness/liveness, PDB/affinity, backup/restore e failover multi-host reale. Se le risorse gratuite indipendenti non esistono, il gate resta blocker e non si dichiara HA production-ready.

### Fase K8 — CI, freeze e release

La CI sul candidato Kraken deve eseguire lint/typecheck dove applicabile, unit e integration separate, migrazioni upgrade/rollback, test API/RBAC/retention/outbox, test frontend/JS, Compose config e limiti, dependency/container scan, SBOM, secret scan, build di pacchetti e smoke su installazioni disposable. I gate di release dipendono esplicitamente da tutti i job richiesti e riportano commit e hash. Ripetere security audit dopo il feature freeze.

**Gate GA:** feature approvate hanno acceptance/evidenza; nessun Critical/High non gestito; retention e restore provati; security review sul tree candidato; pacchetti standalone/suite e join da Aegis-only verificati sullo stesso commit; matrice di supporto onesta; benchmark Kraken definisce capacità; CAPE è opzionale e limitato secondo l’evidenza; CI verde; runbook e canale di supporto coerenti. K8s/HA è incluso solo dopo decisione basata su benchmark e prova multi-host. Nessun gate obbligatorio in corso/fallito/non provato viene trasformato in claim GA.

## 5. Corsie di lavoro e ownership iniziale

Massimo quattro corsie attive **in totale** nel programma Aegis+Kraken, non quattro per microservizio; il limite scende se FreeBuff/provider offre meno slot o se review, host o test condivisi sono saturi. Task eccedenti restano in coda e vengono lanciate quando si libera capacità, non si aprono istanze che non si riesce a seguire. Usare il registro operativo globale definito in [`AEGIS_5.0_ACTION_PLAN.md` §3.3](AEGIS_5.0_ACTION_PLAN.md): un ID/outcome, owner/istanza, branch/worktree/commit, path, dipendenze, stato e ultimo checkpoint per ogni task. I nomi delle corsie assegnano responsabilità di pianificazione, non autorizzano subito modifiche al codice: ogni task va rebaselinato sul commit che sarà effettivamente lavorato. Path condivisi o migrazioni si assegnano a un solo owner.

| Corsia | Path primari | Outcome verificabile | Dipendenze |
|---|---|---|---|
| K0 — coordinamento, contratti e release gate | solo coordinatore; registro task, claim matrix, gate | baseline, backlog, change control, integrazione | seriale prima di ogni wave; nessun code ownership altrui |
| K1 — auth, RBAC e API | `services/kraken/app/core/`, `app/api/v1/`, router e migration assegnate esplicitamente | permessi, SSO role mapping, API object auth | threat model; schema/migration seriali |
| K2 — pipeline, sensori e deception | `services/kraken/honeypot/`, `rdp/` e test assegnati | telemetria verificabile, sessione ricostruibile e failure visibility | K1 sui contratti API; K2b per profili high-interaction |
| K2b — runtime VM e boundary | orchestration/provider/sandbox path assegnati dal coordinatore, senza sovrapporre CAPE e sensori | provisioning guidato, isolamento provato, limiti e reset; modalità opzionale | permessi/hypervisor host; threat model; benchmark risorse |
| K3 — file analysis, retention, object store e outbox | `services/kraken/app/services/{file_analysis,object_store,retention,outbox,aegis_ingest}.py` e test dedicati | lifecycle sample, delivery, backup manifest | K1 su permessi; storage schema assegnato |
| K4 — UI Kraken e cockpit | `services/kraken/app/templates/`, `app/static/js/`, `frontend/.../Kraken.tsx` assegnato dal owner frontend | workflow/accessibilità/troubleshooting | API contract frozen; path frontend coordinati |
| K4b — cyber-range Lab (ritirato 2026-12-30) | nessun path attivo; storico `LabRun`/`/ops/lab-runs`; handoff UI/core | fuori GA: nessuno sviluppo; backend native lab rimosso | — |
| K5 — packaging e deployment | `packaging/server/kraken/**`, Kraken README/runbook; Compose condivisi solo gatekeeper | stand-alone, suite wiring, join, backup/upgrade | K0 e K1; compose/env seriali |
| K6 — capacity, benchmark ed evidence | `docs/benchmarks/5.0/` e harness Kraken dedicati | workload tier, raw metrics, decision record K8s | target workload definito; non modifica runtime owner |
| K7 — security review indipendente | appraisal read-only; fix affidati ai path owner | review sul tree freeze, finding e regressioni | feature freeze; non modifica autonomamente i file degli altri |
| K8 — operations/documentation | docs/runbook assegnati esclusa l’evidence K6 | onboarding, support matrix, incident/maintenance guides | cambia insieme al comportamento; links verificati |

Le modifiche a `docs/PLAN_5.0/STATUS.md` sono append-only. I file `docs/AUDIT_AEGIS_KRAKEN_2026-12-23.md` e altri audit locali preesistenti non sono input canonici da riscrivere o includere senza verifica.

## 6. Matrice iniziale claim → prova richiesta

| Claim Kraken | Stato documentale | Prova richiesta prima del claim GA |
|---|---|---|
| Standalone e suite | percorso/pacchetti descritti | clean install, boot, health, join, upgrade e separazione dei lifecycle sullo stesso commit |
| SSO e ruoli | login locale e SSO Brain→Kraken presenti | matrix viewer/analyst/admin, mapping claim, revoca, endpoint negativi, audit |
| Retention file analysis | gap statico su directory/job/object store | aging test locale/S3, quota, deletion audit, error path |
| Outbox Kraken→Aegis | firma/retry/dedup presenti nel codice e test | live interop con Brain, secret rotation, outage/replay, dedup; non dichiarare exactly-once |
| Sensor fidelity | engines/profiles presenti; RDP live incompleto | test protocol-by-protocol con peer IP, sessione, azioni e failure metrics |
| File analysis | triage statico e provider opzionali | coverage bounded, falsi verdict, timeout, report provenance; no AV claim |
| Sorgente C/C++ | coverage/risultato del motore statico da migliorare | fixture calcolatrice benign, malformata e indicatori sintetici; stato parser/verdetto/coverage separati, nessun `unknown` privo di motivazione |
| CAPE sandbox | adapter e guida presenti; provider esterno | boundary/isolation e support profile; altrimenti opzionale non disponibile |
| Native lab | rimosso dal backend il 2026-12-30; fuori GA | nessun claim; resta solo lo storico `/ops/lab-runs` |
| Deception high-interaction | livelli di interazione da ricontrollare; RDP live incompleto | session fidelity, isolamento VM, egress block, telemetry/cleanup; nessun claim host-reale senza prova |
| Dynamic analysis gestita | provider CAPE opzionale e infrastruttura non inclusa per assunzione | wizard/preflight, profili on-demand, boundary, resource cap, hash/provenance e cleanup; fallback solo verso static, mai `clean` |
| Lab cyber-range multi-host | K4b escluso dalla GA il 2026-12-30 | nessun claim; non sviluppare né presentare la simulazione come cyber-range |
| Alert/evidence quality | UI/correlazione da migliorare | campi spiegabili, fatti/inferenze/ignoto, fonti e prove linkate; test API/UI e cross-contract Aegis senza database condiviso |
| UI analyst | cockpit read-only e console Kraken | E2E su build candidato, keyboard/a11y, stati error, chart equivalenti e drill-through |
| Capacity | misure idle e breve attività | benchmark Kraken-on con workload, latency, error, resource e growth criteria |
| Backup/restore | procedure Aegis, non Kraken E2E | backup cifrato e restore Kraken, conteggi/oggetti/health verificati |
| K8s/HA | chart attuale solo Aegis | decisione dopo benchmark; se richiesto, chart Kraken e failover/restore su host indipendenti |

## 7. Scope non promesso e blocker espliciti

- Multi-tenancy, OIDC/SAML/SCIM, Kubernetes Kraken, HA Kraken e capacità throughput numeriche restano fuori dai claim fino a decisione/implementazione/prova.
- Il triage statico non è antivirus e le Sigma candidate non sono regole di detection validate.
- CAPE dipende da un’infrastruttura esterna. Il progetto tenta di usare risorse esistenti gratuite; disponibilità KVM/VM, isolamento e permessi non sono assunti. Nessun acquisto.
- La raccolta RDP end-to-end da client live, il restore Kraken, l’installazione pulita su target supportati e il join user-friendly restano gate.
- Il chart Helm Aegis non copre Kraken. L’inclusione Kraken in Kubernetes richiede prove e decisione separate.
- Windows/Linux supportati devono essere elencati per host/runtime Docker e installatore. Docker Desktop ha limiti di source-IP documentati; non generalizzare le prove Linux Engine.
- Nessuna garanzia di suono nelle notifiche: il box di domanda dipende dalle impostazioni client Manus/OS.

## 8. Documenti di riferimento

- [`AEGIS_5.0_ACTION_PLAN.md`](AEGIS_5.0_ACTION_PLAN.md) — piano Aegis, protocollo di lavoro indipendente e confini dei servizi.
- [`PLAN_5.0.md`](PLAN_5.0.md) e [`PLAN_5.0/STATUS.md`](PLAN_5.0/STATUS.md) — decisioni storiche e ledger append-only.
- [`ARCHITECTURE.md`](ARCHITECTURE.md), [`PACKAGING.md`](PACKAGING.md), [`KUBERNETES_HA.md`](KUBERNETES_HA.md), [`OPERATIONS.md`](OPERATIONS.md) — contratti di servizio, pacchetti e runbook generali.
- [`KRAKEN_DETONATION.md`](KRAKEN_DETONATION.md), [`KRAKEN_LAB.md`](KRAKEN_LAB.md), [`SECURITY_REVIEW_KRAKEN_5.0.md`](SECURITY_REVIEW_KRAKEN_5.0.md) — limiti e prove già documentate; `KRAKEN_LAB.md` conserva la storia del Lab ritirato e le primitive condivise.
- [`benchmarks/5.0/consumption.md`](benchmarks/5.0/consumption.md), [`benchmarks/5.0/kraken-lab.md`](benchmarks/5.0/kraken-lab.md) — misure di consumo e misura storica del Lab; non equivalgono a capacity benchmark Kraken.
- `services/kraken/README.md`, `packaging/server/kraken/README.md`, `packaging/server/aegis-suite/README.md` — componenti e percorsi di installazione.

## 9. Avanzamento 2026-12-30 — K3b/K4 runtime nativo Linux/KVM

Corsia `5.0/par-kraken-analysis` (nessun push/merge/tag/deploy). Avanzamento
verificato sul piano GA Kraken:

- **K3b/K4 (parziale PASS):** runtime QEMU/KVM nativo, golden image Linux
  pre-provisionata, overlay/campione/config read-only, `-nic none`, serial
  evidence, cleanup verificato; gate reale WSL2/KVM **PASS** (7,74 s) e gate
  provider reale `run_native_detonation` **PASS** (9,9 s). Evidenze in
  `docs/benchmarks/5.0/raw/kraken-native-vm-gate-2026-12-30.json` e
  `kraken-native-provider-gate-2026-12-30.json`.
- **Default migrato:** `DETONATION_PROVIDER=native` in config, `.env.example`,
  Compose root/server, packaging Kraken e CLI Linux/Windows; `http`/`cape`
  restano opt-in. CAPE non è rimosso: restano i criteri 2–6 di
  `KRAKEN_NATIVE_DETONATION_HANDOFF.md` §5.
- **UI:** stati nativi/cleanup/isolation/artifacts in `analysis.js` e test
  `test_ui_k5`; browser/E2E e screen reader non verificati.
- **Aggiornamento serale 2026-12-30 (chiusure backend):** guest agent `/2` e
  limiti (nobody, PIDs/file, overlay, boundary senza `loop*`/mount condivisi),
  boundary gate reale 35/35 PASS (18,13 s, concorrenza 2 + terza rifiutata,
  TTL/reset/cleanup, nessun socket/processo residuo), runtime gate v2 PASS e
  guardia d'immagine con QEMU: provider gate reale in container con `/dev/kvm`
  PASS (7,8 s); overlay Compose dev e packaging (`docker-compose.native-vm.yml`)
  con config valida; outbox `raw.analysis_summary` opt-in
  (`AEGIS_INGEST_ANALYSIS_SUMMARY_ENABLED=false` di default, test compatibility
  Brain); SK-14 lato repo chiuso (servizio `aegis-kraken-backup`, pass-through
  S3, mount status read-only `0640`/GID, passphrase `postinst`/Windows,
  `Dockerfile.backup` compatibile classic builder, test statici); retention
  audit (`AUDIT_RETENTION_DAYS=365`) con evidenza di cancellazione; audit
  tamper-proof resta responsabilità Operatore/WORM esterno. Evidenze raw:
  `kraken-native-boundary-gate-2026-12-30.json`,
  `kraken-native-runtime-gate-v2-2026-12-30.json`,
  `kraken-native-container-provider-gate-2026-12-30.json`,
  `kraken-backup-status-permissions-2026-12-30.txt`.
- **Gate ancora aperti per GA Kraken/K3b:** guest Windows (manca golden image +
  agente), `high_interaction` (altra sessione), escape/stress e contatori
  firewall/host su host fisico, `docker compose run` del gate (plugin Compose
  assente in WSL), benchmark overhead, review indipendente, browser/E2E,
  clean install/upgrade/join, pacchetti/firma/rollback, K8s/HA, corpus
  etichettato, RPO produttivo misurato su host fisico.
- **Prossimi passi eseguibili senza nuovi host:** completare browser/E2E e
  screen reader quando disponibili, chiudere i gate documentali e usare
  l'overlay Compose su host Linux/KVM dedicato per il test via Compose; i gate
  live restano bloccati finché mancano host/guest/risorse dedicate e non vanno
  dichiarati GA.
