# Aegis 5.0 — piano operativo verso la GA

**Stato:** proposta operativa approvata per la documentazione, 2026-12-24. Questo documento è la fonte di lavoro per il solo perimetro Aegis; non sostituisce i contratti tecnici né il ledger storico. Il piano Kraken separato è in [`KRAKEN_5.0_ACTION_PLAN.md`](KRAKEN_5.0_ACTION_PLAN.md).

> **Aggiornamento autorizzazione (2026-12-28):** Cristian ha esplicitamente autorizzato l'integrazione progressiva del lavoro verificato nel branch locale `dev` (con `main` escluso, nessun push/tag/deploy). Le istruzioni precedenti che vietavano di modificare `dev` sono superate per questo incarico; restano valide tracciabilita, verifica per ogni gruppo e rollback.

## 1. Scopo, decisioni ferme e definizione di riuscita

Portare Aegis 5.0.0 a una GA ampia, competitiva e verificabile su Windows e Linux, completando le feature già promesse e chiudendo i gate di prodotto, sicurezza, affidabilità, installazione, deployment e manutenzione. L’analista SOC guida l’esperienza; gli altri pubblici ricevono onboarding e viste guidate. macOS è escluso. Non fissare una data artificiale: ogni gate è chiuso con una prova, oppure registrato come blocker con input mancante e claim che non può essere fatto.

Vincoli non negoziabili: “Budget monetario zero in assoluto”; `main` escluso; dal 2026-12-28 è autorizzata l’integrazione locale verificata in `dev` (nessun push/tag/deploy). Nessun acquisto, spesa, deploy o migrazione impliciti. Se un canale, firma o test richiede risorse non possedute e non ottenibili gratuitamente, documentare il blocker e il limite di supporto. Community best effort, senza SLA. Le firme gratuite e il loro trust model vanno descritti con precisione; non chiamare pubblicamente un artefatto production-trusted se la verifica non lo prova. Un MSI self-signed non va presentato come trusted per default su Windows; import/gestione centralizzata del certificato è un requisito operativo distinto. Non presupporre che Store, tenant, certificati, host o servizi gestiti siano disponibili gratuitamente: validarli prima di includerli nella matrice.

Il percorso prodotto end-to-end è: **evento/telemetria di un sensore → ingest e stato affidabilità visibile → SentinelX con enrichment/OSINT e verdetto tracciabile → alert/caso e indagine → decisione/autorizzazione → remediation reale sul target → conferma indipendente dell’esito → eventuale rollback → chiusura dell’alert solo dopo verifica positiva**. Telegram è un canale di notifica, non il decisore né un bypass dell’autorizzazione. Il vertical slice dimostra coerenza, non limita il miglioramento dell’intera piattaforma: dashboard, grafici, timeline, log, ricerca, fleet, onboarding e operatività sono inclusi.

Autonomia configurabile per regola e azione: proposta come default; esecuzione automatica opt-in soltanto per azioni circoscritte, reversibili e con TTL; approvazione umana per azioni ad alto impatto. Nessuna promessa di antivirus. `resolve` non equivale a “marcare risolto”: deve coordinare remediation o verificare l’azione già eseguita, registrare attore/risultato/evidenza e chiudere soltanto quando il criterio di successo è soddisfatto. Errori, offline, timeout, replay o rollback non devono produrre uno stato di successo fittizio.

### 1.1 Confini dei due servizi e distribuzione in suite

Aegis e Kraken restano componenti installabili e operabili separatamente: Kraken ha database, Redis, sensori e broker propri; non si introduce un database condiviso. Il canale Kraken→Aegis è l’outbox HTTP firmato HMAC secondo il contratto esistente; l’integrazione Aegis→Kraken è l’accesso SSO/UI delegato, non un collegamento arbitrario tra backend. `aegis` e `kraken` mantengono pacchetti e lifecycle autonomi; `aegis-suite` li compone opzionalmente, configura rete condivisa, secrets d’integrazione e monitoring comune senza duplicare o fondere i loro payload. Ogni modifica Aegis deve continuare a funzionare con Kraken assente; i gate di release verificano sia gli artefatti separati sia la composizione suite sul medesimo commit, e provano il contratto d’integrazione. Questo piano non definisce né certifica il piano GA Kraken.

**Qualità informativa degli alert:** Aegis deve mostrare alert comprensibili e investigabili, non aggregati di campi ambigui. Ogni scheda distingue osservazioni, inferenze e dati ignoti; spiega severità e confidenza separatamente; rende visibili asset/entità e impatto, timeline normalizzata, fonte e salute del sensore, evidenze grezze con provenienza, regole/indicatori contributori, correlazioni e dedup, raccomandazione e stato/esito verificato della remediation. Il contratto Aegis resta autonomo; l’interoperabilità con Kraken usa solo campi/versioni espliciti nei contratti API/outbox, senza database condivisi.

## 2. Baseline e interpretazione delle evidenze

Baseline statica locale del repository ispezionata il 2026-12-24: HEAD `532eda333aa5800a2814e0b395e6f74494ecaf3c`, branch `5.0/integration-w3-w4`, 68 commit avanti rispetto al remote tracking configurato. L’unico file non tracciato osservato era il rapporto audit preesistente `docs/AUDIT_AEGIS_KRAKEN_2026-12-23.md`; non fa parte del piano né va incluso per errore. Durante quella verifica statica non sono stati eseguiti test, fetch, chiamate allo stack, rebuild o interventi runtime. Una distinta ispezione browser read-only dello stack live è stata eseguita il 2026-12-24; i suoi risultati e limiti sono registrati nella Fase 3 e in `docs/benchmarks/5.0/ui-audit.md`.

Il `STATUS.md` registra già molto lavoro: SentinelX/OSINT e proposte policy; regole statiche/Sigma/correlazione; flussi, policy firewall/DNS e UI SOC; UI a cinque aree, accessibilità e test browser; package server e agent, varianti offline, Helm, restore/HA in WSL e soak. Queste registrazioni sono evidenza storica da ricontrollare contro commit/artefatti finali, non una certificazione del HEAD o dell’intero prodotto. In particolare:

- un unit test, un mock, un render Helm o una build di pacchetto non equivalgono a un test su host pulito o hardware reale;
- i due namespace WSL usano lo stesso kernel e non provano HA su host indipendenti;
- la documentazione riporta soak iniziato il 21 dicembre e previsto terminare il 28 dicembre 2026; il risultato va letto dall’output finale, non dedotto dalla data;
- alcuni blocchi `STATUS.md` dichiarano limiti ancora aperti: provider testati solo con mock, payload/runtime non provati su hardware, clean-host upgrade, monitoring live, K8s multi-node e corpus detection operatore;
- i fix frontend del 24 dicembre su permessi/identità/accesso da tastiera richiedono CI/E2E eseguita sul codice finale;
- il comportamento Telegram e il ciclo API/UI di resolve vanno provati end-to-end. L’assenza di una prova nel ledger non dimostra da sola l’assenza di codice.

Fonte di verità: codice e test al commit oggetto del gate, log grezzi/evidenze con data e hash, `docs/PLAN_5.0/STATUS.md` per la cronologia. I brief storici e `ACTION-PLAN-REMAINING.md` non sono una fotografia affidabile dello stato corrente. Le correzioni append-only più recenti prevalgono sulle note storiche, senza cancellare la storia.

## 3. Regole di lavoro multi-istanza e integrazione

### 3.1 Isolamento

Ogni unità autorizzata riceve un worktree e un branch dedicati, con baseline/commit di partenza dichiarati, un proprietario, path esclusivi e un criterio di completamento. Niente due agenti sullo stesso path. Le attività non sono pronte per l’assegnazione se richiedono di modificare file condivisi senza un coordinatore nominato.

L’integrazione avviene solo in **nuovi branch d’integrazione** creati dal coordinatore. `dev` e `main` non si usano né si modificano. Non fare cherry-pick/merge di lavoro non revisionato o senza prove. Per questa consegna documentale le modifiche restano locali: nessun commit e nessun push.

### 3.2 Path e contratti condivisi

Usare `docs/PLAN_5.0/CONTRACTS.md` e la tabella C9 come mappa iniziale, quindi riconfermarli contro HEAD all’apertura di ogni wave. Ownership da rispettare: sensori Go/event schema (WS-S); resto agent Go (WS-G); flow/capture/device applier (WS-R); Brain base (WS-A); detection (WS-DT); policy (WS-N); frontend (WS-U); test/evidence (WS-Q); docs/runbook (WS-D); packaging/CI (WS-P). `main.py`, router API, compose, changelog, metriche, DB migration, schema, dashboard/alerting Prometheus ed env condivisi sono punti d’integrazione nominati, non file “liberi”.

C1–C11 restano congelati salvo change task separato e autorizzato. Ogni variazione di API, event schema, wire, metriche, migrazioni, env o asset deve dichiarare consumatori, compatibilità, piano d’ordine, rollback e test. Una migrazione DB ha un proprietario e un ordine seriale; le migrazioni non vengono combinate implicitamente. Il coordinatore tiene un registro di branch, path riservati, dipendenze, commit base, status check e conflitti.

### 3.3 Limite di parallelismo e handoff

Massimo quattro corsie implementative attive **in totale** per il programma Aegis+Kraken (non quattro per piano), da ridurre al numero di istanze/slot effettivamente disponibili, alla quota del provider e alla capacità di review dell’operatore. Le task ulteriori restano in coda con priorità e dipendenze, non si lanciano istanze che non si riesce a seguire. Contract freeze, migration head, release freeze, prove hardware e soak sono gate seriali. Docs/evidence operano in continuo senza invadere i path degli implementatori.

Il coordinatore mantiene un unico registro operativo per entrambe le code, con ID, outcome, servizio/area, owner e istanza, branch/worktree/commit, path assegnati, dipendenze, stato (`queued / ready / running / blocked / review / done`), ultimo aggiornamento, prove attese e blocker. Ogni istanza ha un solo task attivo e rende handoff/checkpoint quando raggiunge un limite; task indipendenti possono procedere, mentre le dipendenze restano esplicite. Usare il registro/board già disponibile; il piano non presuppone che FreeBuff o un provider offra più slot o automazione di quanta ne consenta davvero.

**Modello orchestratore/worker:** un’istanza AI principale fa da orchestratore: legge il piano, crea e assegna task atomici, mantiene coda/dipendenze/registro, raccoglie checkpoint e report, gestisce conflitti e review e comunica direttamente con l’utente. I worker eseguono solo i task assegnati, riportano stato e domande all’orchestratore e non contattano l’utente in parallelo né duplicano quesiti. L’orchestratore inoltra all’utente solo decisioni che cambiano scope/rischio, tramite box interattivo secondo §3.3; per il resto assegna default documentati e prosegue. Il suo ruolo di coordinamento consuma uno slot FreeBuff/provider: worker simultanei = minimo tra 4 corsie, slot residui dopo l’orchestratore, capacità di review e task indipendenti pronti. Se FreeBuff non supporta spawn/handoff automatici, lo stesso modello si esegue manualmente con registro e worker in coda; non si presume una capacità non verificata.

**Autonomia e continuità di lavoro:** ogni istanza procede senza pause per conferme di routine, usa le decisioni già registrate e il default più prudente quando non cambia il prodotto o il rischio. Se emerge una decisione davvero bloccante, sospende soltanto il task dipendente, registra il punto preciso e continua tutte le attività indipendenti; non mette in pausa l’intero programma. Non inventa requisiti né esegue azioni esterne, distruttive o ad alto impatto per evitare una domanda. L’istanza worker prepara il quesito nel proprio handoff; il coordinatore lo presenta all’utente con il box interattivo (mai come domanda in chat). Ogni box contiene al massimo **9 domande**; preferire una decisione per box, e per ciascuna indicare raccomandazione e 2–4 alternative concrete. Se il box non consente risposte indipendenti a più quesiti, dividerli in box distinti, sempre entro il limite. Evitare duplicati: in attesa della risposta si lavora sul resto; se nulla è indipendente, il solo task bloccato resta in attesa con stato e input richiesto espliciti.

**Avviso sonoro:** usare il box di domanda come notifica prioritaria e richiedere il suono solo se il client Manus/OS lo supporta. L’istanza non può garantire né forzare un suono tramite questo piano o il box: dipende dalle impostazioni di notifica del client e del dispositivo. Non riprodurre beep locali, script, chiamate o notifiche esterne come sostituti; se il suono non è disponibile, il box resta il canale ufficiale e il task indipendente continua.

Ogni handoff tra istanze AI è un brief autosufficiente salvato o fornito insieme a: goal, cosa non fare, path consentiti/vietati, prerequisiti, stato attuale con commit, contratti, acceptance binaria, comandi test, ambiente necessario, artefatti da allegare, report richiesto e condizioni di stop. Non chiedere a un agente di inferire requisiti dalla chat o di dichiarare “done” sulla base del solo build.

**Scheda obbligatoria per ogni task:**

```text
ID e outcome utente:
Owner / branch / worktree / commit base:
Path consentiti:
Path vietati e owner dei path confinanti:
Prerequisiti e contratti:
Stato/evidenza di partenza:
Modifica richiesta e non-scope:
Acceptance criteria numerati (happy path, errore, permessi, replay/offline se pertinenti):
Test unit / integrazione / E2E / host richiesti:
Artefatti grezzi e checksum da produrre:
Rischi, rollback e stop condition:
Dipendenze/consumatori da aggiornare:
Esito: pass / fail / blocked + comandi ed exit code reali:
```

Il report di un’istanza non è approvazione. Il coordinatore verifica diff, test, evidenza, segreti e ownership prima di proporre l’integrazione.

**Uso con DeepSeek V4.1 Flash Fast o un altro modello non calibrato:** il piano non presume né certifica finestra di contesto, qualità di coding, accesso ai tool o capacità di eseguire test di quel modello. Non consegnare l’intero piano come singolo task: estrarre un brief atomico dalla scheda sopra, assegnare un solo outcome e path disgiunti, fornire commit/contratti/fonti pertinenti ed acceptance eseguibili. Il modello deve leggere prima brief e path autorizzati, ispezionare il codice reale, riportare ciò che non può verificare e fermarsi sui conflitti; il coordinatore integra e riesegue i gate. Se perde contesto o non chiude una prova, spezzare il task e trasferire esplicitamente stato, file toccati e comandi, senza chiedere di ricostruire l’intera conversazione. Questa disciplina consente di usare un modello veloce su task circoscritti, ma non sostituisce revisione né abilita a dargli una corsia intera senza scomposizione.

## 4. Fasi, dipendenze e gate

Le fasi riordinano l’esecuzione residua rispetto al codice di oggi; non riaprono feature già finite senza una lacuna o una regressione documentata.

### Fase 0 — Re-baseline e backlog verificabile (gate seriale)

- Ricostruire stato working tree/commit/branch e riferimenti remoti accessibili; non modificare `dev`/`main`. Per la presente consegna nessun fetch richiesto.
- Creare la matrice claim → implementazione/path → consumer/UI → test → raw evidence → limite → stato (verificato / parziale / non provato / bloccato).
- Deduplicare i task già presenti nei brief; non assumere che “done” del ledger corrisponda a GA.
- Riconciliare conflitti attuali noti: `DECOY_ACCESS` riservato vs H4 che ne riporta uso live; producer `NETWORK_FLOW` vs freeze; mismatch stato incident/policy dopo rollback; `resolve` come chiusura API vs remediation reale; policy uninstall di `C:\ProgramData\Aegis`; firma free-only/GA vs istruzioni production signing; support matrix build vs runtime.
- Uscita: baseline con commit e data, lista atomica dei blocker Aegis, owner per workstream, contratti/path riservati e input gratuiti disponibili. Nessun test distruttivo per fare inventario.

### Fase 1 — Correttezza e rischi critici

Priorità a perdita dati e falsi successi, sicurezza/rbac, execution trust, secrets, agent update/recovery, canale comandi, policy per host corretto, audit e rollback. Ogni finding Critical/High ha fix + regressione + prova; finding non risolto resta accettato formalmente con owner, motivazione, mitigazione e scadenza, senza nasconderlo nel report.

Gate: nessun Critical/High non gestito; API e wire invariati o change task approvato; test regression; documentazione di configurazione/runbook aggiornata nello stesso task.

### Fase 2 — Fondazioni sensori e contratti (priorità 1)

Chiudere l’affidabilità/visibilità operativa prima di estendere il volume detection: enrollment, heartbeat, online/offline/stale, version, capability e `sensor_mode`, ultimo evento, backlog/ritardo/ingest error, eBPF/ETW fallback e aggiornamento. Windows e Linux separati per versioni/privilegi; distinguere fallback, sensore assente e host sano con zero eventi. Quantificare volume, CPU, memoria, spool e perdita oltre il cap. Nessun payload di telemetria sensibile nei log.

Gate: prove agent→Brain→DB/API→Fleet UI su Windows e Linux; outage e recovery; errore ingest visibile; evento valido end-to-end; i campi schema/UI/rules hanno mapping; nessuna promessa di parity se una modalità o host non è stata eseguita. C2 e C5 chiusi e documentati; eventuali cambi successivi passano per change task con tutti i consumer.

### Fase 3 — Detection endpoint e SentinelX/OSINT (priorità 2)

Baseline prima di tuning e prima di aggiungere nuove regole. Il controllo prioritario è ridurre i falsi positivi evidenti che stanno già saturando Triage, non aumentare il volume di detection. Per ogni regola: sorgente/evento richiesto, MITRE mapping, severity/confidenza, false-positive rationale, test positivo e negativo, coverage per OS, costo e motivazione per regole senza hit. Ogni regola attiva deve essere riprodotta su fixture benigne e avversarie; i risultati vanno separati per regola, sorgente, OS e stato/qualità del sensore. Usare corpus etichettato con checksum, provenance e split; non tarare sul solo replay sintetico né nascondere errori di telemetria con suppression globale. Se manca un corpus operativo rappresentativo, dichiarare lab-only e non fare claim di precision/recall produttiva.

**Finding operativo da UI live (2026-12-24):** nello snapshot di Triage erano visibili 150 alert totali, 149 unresolved e 1 critico aperto; comparivano ripetizioni di alert UEBA su TCP rate e CPU/RAM e rilevamenti di port sweep associati a `127.0.0.1`. Con 101 sensori degraded e oltre 6.100 eventi persi mostrati nello stesso snapshot, questi casi sono candidati prioritari a falsi positivi o a rilevamenti non attendibili: non vanno trattati come confermati senza evidenza corroborante, provenienza e qualità di raccolta. Un port sweep sul loopback, in particolare, deve distinguere scansione locale legittima, test/health-check, artefatto del generatore e attività realmente malevola; la sola etichetta “port sweep” non basta. Alert ripetuti devono essere deduplicati/correlati senza perdere i link agli eventi originari. Questo riscontro è un campione osservato in UI, non un ground truth su tutti gli alert o una misura statistica della precisione.

**Gate anti-falso-positivo:** (1) esportare o ricostruire, in ambiente autorizzato e con redazione, un corpus che copra tutte le famiglie di alert attive e i casi live segnalati; (2) etichettare ogni campione con esito (`true positive`, `false positive`, `inconclusive`), motivazione e qualità/provenienza; (3) introdurre fixture negative per loopback/localhost, traffico chiuso o a zero byte, processi legittimi di sistema, anomalie di risorse e replay/duplicati; (4) misurare precision, recall, FP per regola e volume di alert duplicati prima/dopo con metodologia e intervalli espliciti; (5) disabilitare, correggere o declassare in modo motivato le regole che falliscono i test negativi, con regressioni automatiche; (6) impedire che sensori degraded, eventi persi, campi essenziali assenti o mapping host/OS incoerente vengano presentati come detection confermata. Nessuna soglia di qualità commerciale è inventata dal piano: la soglia per GA deve essere definita prima del tuning sulla baseline misurata e risultare verificabile; in sua assenza il claim detection resta limitato e il gate non è superato.

SentinelX: documentare ogni fonte OSINT (attualmente da verificare contro configurazione/codice: VirusTotal, AbuseIPDB, Shodan), input/IOC, provenance, freshness/TTL, caching, rate-limit/quote, timeout, error/fallback, confidence e privacy. Dati mancanti o provider down non diventano un verdetto “clean”. Coprire enrichment automatico, gestione conflitti, regole/proposte deduplicate, audit e UI. Test offline/mock per determinismo più test provider effettivi solo con accesso/quote già disponibili e autorizzati; nessun acquisto.

Gate: il verdetto è riproducibile e spiega le fonti; degradazione di un provider è visibile; regole generate sono in proposta e non applicate senza autonomia autorizzata; corpus/coverage dichiarati con checksum e limiti. In aggiunta, ogni regola candidata al rilascio supera i test negativi pertinenti; la baseline e il delta dei falsi positivi sono pubblicati per regola/fonte/OS; i casi inconclusivi non sono contati come veri positivi e non generano remediation automatica. Il gate di qualità non è superato se la UI continua a presentare alert non corroborati come incidenti confermati o se non è possibile distinguere duplicati e telemetria degradata.

### Fase 4 — SIEM, pipeline, alert/case e remediation (vertical slice)

Ingestione SIEM dopo stabilità sensori: protocolli e fonti promessi nell’inventario, parsing, timestamp, normalizzazione, backpressure, rate limit, retention, dedup/replay, malformed event e stato pipeline. Per syslog UDP rendere espliciti listener, bind, queue/drop e failure mode; non chiamarlo affidabile oltre la prova.

**Acceptance della qualità alert/case:** la API conserva timestamp di evento e ricezione, timezone/normalizzazione, sorgente, identificativi e link all’evidenza raw, provenance/hash quando applicabile, stato del sensore e campi mancanti. Severità non equivale a confidenza; entrambe hanno motivazione/versione e non sono inventate se il dato manca. Correlazioni e dedup preservano i riferimenti agli eventi originali. Il workflow permette all’analista di registrare `true positive`, `false positive` o `inconclusive`, con motivazione, attore, timestamp ed evidenze, e di correggere la disposizione con audit. Un’etichetta falsa positiva non crea da sola una suppression globale o una modifica automatica della regola. La UI espone il ciclo proposta→approvazione→azione→verifica→rollback/errore; nessuna sintesi generata sostituisce evidenza, fonte o audit.

Unità indipendenti con interfaccia coordinata:

- **Ingest/normalizzazione:** source→parser→schema→DB/API; fixture reali anonimizzate, malformed input e load boundary.
- **Alert/case API:** lifecycle create/update/assign/disposition (`true positive` / `false positive` / `inconclusive`)/resolve/reopen, idempotenza/concorrenza, ruoli, attore/motivazione/timestamp/evidence e audit di correzione, paginazione/retention; nessuna suppression globale implicita dalla disposizione di un singolo evento.
- **Remediation orchestrator:** action policy, approval, dry-run, target selection, nonce/replay, TTL, comando, ACK e status; non sovrapporre ownership con device applier.
- **Agent applier:** apply/rollback/state, regole non invasive al firewall operatore, hash ruleset, offline/reboot, duplicate command e kill.
- **UI SOC:** mostra stato di decisione, approvazione, applicazione, verifica, errore/rollback e audit; non mostra “resolved” prima del risultato.

Gate end-to-end con target Windows e Linux per le azioni supportate: proposta → approvazione o rifiuto → apply dry-run/real controllato → prova della regola sul dispositivo → ACK/hash → rollback → verifica dello stato → resolve solo al successo definito. Includere offline, timeout, risposta persa/replayed, permesso negato, target errato e rollback fallito; DB, device e UI devono convergere o mostrare chiaramente inconsistenza/indagine necessaria. Il test live di un’azione firewall richiede target disposable e consenso operativo separato.

### Fase 5 — UI intera, qualità d’uso e Telegram

La UI SOC copre overview, fleet/sensor health, alert triage, incident/case, investigation/timeline, regole/detection, SentinelX/OSINT, firewall/DNS, SIEM/log/search, capture, audit, settings e ruoli. Migliorare anche grafici e timeline; preservare le promesse effettivamente supportate. La scheda alert deve dare prima il riassunto leggibile e poi drill-down alle prove, separando in modo esplicito fatti, inferenze, incertezza e dato assente; mostrare severità motivata distinta dalla confidenza, entità/asset e impatto, timeline e fuso orario, fonte/sensore e salute, evidenze raw/provenance, contributi di regole/indicatori, correlazioni/dedup, raccomandazione, remediation e suo risultato verificato. L’analista deve poter classificare e motivare il singolo alert come vero positivo, falso positivo o inconclusivo e correggere la classificazione con audit; il feedback non deve disattivare o sopprimere in blocco una regola senza revisione e test di regressione. Riepiloghi automatici sono ausilio non autorevole e sempre collegato alle fonti. Ogni vista ha stati loading, empty, error/retry, offline/stale e permission-denied pertinenti, timestamp/timezone, origine/provenance, filtri e paginazione. Grafici devono avere riepilogo/tabella accessibile equivalente; keyboard, focus, mobile/reflow e contrast verificati sulle schermate SOC prioritarie.

Telegram resta notifica. Inventariare l’implementazione esistente; testare settings/save/reload, test-send, severity/filter/enable, token non mostrato o registrato, chat allowlist/identity e autorizzazioni secondo il codice reale, rate limit e privacy/redaction, delivery failure/outage/retry. Nessun comando che applica policy, chiude alert o altera stato può bypassare Brain RBAC, approval e audit. Se bot può ricevere comandi, elencarli e dimostrare che sono read-only o protetti; altrimenti disabilitare/documentare il limite.

Acceptance UI/Telegram: E2E deterministici con fixture per i percorsi di errore e permesso e almeno un E2E integrato del vertical slice senza mock per il servizio reale disponibile; test live mutativi solo su ambiente disposable e autorizzazione specifica. UI testata sulla versione buildata del commit, non soltanto sul dev server.

**UI standalone e suite:** Aegis deve mantenere navigazione, dati e operazioni completi quando Kraken è assente. In `aegis-suite`, la navigazione condivisa deve rendere riconoscibili Brain/Aegis e Kraken, conservare identità e contesto nei drill-through, mostrare stato/errore per servizio senza far collassare le viste dell’altro e non duplicare le mutation Kraken nell’interfaccia Aegis. Il join/integrated UI riusa SSO e contratti versionati; nessuna dipendenza da un database o stato UI condiviso. Le prove coprono entrambi i layout e i ruoli autorizzati.

Per evitare che questa acceptance resti generica, creare task E2E separati, ciascuno posseduto da un solo agente e con path test non sovrapposti:

| Task | Path iniziale riservato | Acceptance minima |
|---|---|---|
| UI-E1 triage e remediation lifecycle | `frontend/e2e/alert-case-remediation.spec.ts` | Classificare un singolo alert come `true positive`/`false positive`/`inconclusive` con motivazione, attore e audit; nessuna suppression globale automatica. Poi alert→case→proposta→approva/rifiuta→apply/errore→rollback→verify→resolve; controllo payload/transizioni, actor e permessi; nessun esito positivo dopo errore o rollback non riuscito; percorso da tastiera. Fixture non mutative e integrazione live separata. |
| UI-E2 stati SOC | `frontend/e2e/ui-states.spec.ts` | Fleet, alerts, incidents, timeline, SentinelX e log/search distinguono loading, empty, error/retry, 401/403, offline e stale dove applicabile; niente uncaught error e nessun empty-state che maschera outage. |
| UI-E3 grafici/timeline/dati | `frontend/e2e/visual-data.spec.ts` | Dataset vuoto, singolo, sparso, paginato e grande; legenda/tooltip/filtri e riepilogo accessibile; timestamp/fuso; focus stabile e detail timeline inline; nessun freeze o perdita di contesto. |
| UI-E4 stato agent/sensore | `frontend/e2e/fleet-health.spec.ts` | Online/stale/offline e ogni `sensor_mode` visibile con capability/ultimo evento/last-seen; degraded/non-collected non equivale a sano; recupero aggiorna lo stato. |
| UI-E5 Telegram settings | `frontend/e2e/telegram-settings.spec.ts` | Admin configura/salva/ricarica/test-send; viewer non invia mutation; success/failure/outage visibili; token segreto non riproposto né stampato; test limitano il bot a notifica. |
| UI-E6 accessibilità SOC | `frontend/e2e/a11y-smoke.spec.ts` | Tastiera/focus/skip-link/drawer mobile e nomi/ruoli accessibili sulle viste SOC prioritarie, desktop e 390×844; nessuna nuova dipendenza senza approvazione; gli screenshot/contrasti non sostituiscono il test semantico. |
| UI-E7 shell suite e drill-through | `frontend/e2e/suite-navigation.spec.ts` | Aegis standalone senza Kraken; suite con SSO e ruolo; navigazione Aegis↔Kraken conserva contesto senza duplicare mutation; Kraken down/403 non oscura Aegis e viceversa; deep link e ritorno funzionano sul build candidato. |

I nomi sono ID di lavoro proposti, non prova che i file non esistano: prima dell’assegnazione verificare il repository e riusare eventuali spec equivalenti. Se un test rivela un bug applicativo, aprire un task fix separato col path di implementazione assegnato al relativo owner, senza far scrivere più agenti nella stessa schermata o servizio. La CI frontend deve avere job espliciti lint → typecheck → build/chunk-budget → E2E; i job di E2E devono dichiarare il commit/build e dipendenze/servizi reali, senza mock dove il gate richiede integrazione.

### Fase 6 — Packaging, installazione, deployment e manutenzione

Un’unica matrice autoritativa `target × OS/version/kernel/arch × package × install tested × runtime tested × support status`. Separare: compilato, CI-tested, runtime-tested, supportato. Windows x64 e Linux sono il commitment principale; Linux deb/RPM da chiarire e testare separatamente se entrambi restano distribuzioni promesse. OpenWrt/architetture router solo con stato lab/support e device indicati. macOS escluso. Ogni pacchetto deve provenire dallo stesso commit della release, con hash, provenance e sidecar di firma coerenti.

Gate lifecycle su target puliti e ripristinabili: install → preflight/check → setup credenziali senza argv → enroll → service/health → backup dati/config → upgrade da asset pubblicato precedente → verifica conservazione identità/config/dati → rollback documentato e provato per i rollback supportati → uninstall con policy esplicita su dati/identità → verifica servizi, task, file e firewall residue → reinstall. Non fabbricare un pacchetto storico locale e chiamarlo release pubblicata. Requisiti elevati Windows e Linux richiedono host posseduto/disponibile; altrimenti marcare `not executed` e non chiamare il canale pienamente verificato.

Profili di deployment da non confondere:

- single-node Compose: install/update/backup/restore, limiti CPU/RAM/disk, health e recovery dopo reboot;
- air-gap/offline: manifest/checksum/immagini, host senza egress, install e health senza registry/DNS esterni;
- Kubernetes/Helm: lint/template **più** install runtime, upgrade/rollback, PVC, readiness, PDB/HPA, guasto pod/nodo e restore;
- HA multi-host: failover/restore con host indipendenti e storage/DB/cache coerenti; la prova WSL resta evidenza same-kernel e non soddisfa questo gate.

Gate manutenzione: runbook verificati per backup/restore, aggiornamenti e rollback, rotazione/revoca credenziali, incidenti firewall/DNS fuori scope, agent offline, capacità disco/spool, retention e purge, monitoring e alert, restore disaster, supporto/community e raccolta diagnosi senza segreti. Definire owner e frequenza di aggiornamento/compatibilità; niente SLA non finanziato.

### Fase 7 — CI/test, security, freeze e release

**CI obbligatoria per il commit release:**

- Brain: lint/type/static security, unit, integration con Postgres/Redis disposable, migrations upgrade e rollback, API/contract e `scripts/ws_check.sh`;
- agent Go: `gofmt`, `go vet`, test, build matrix target OS/arch e capability `-check`;
- frontend: lint, TypeScript, build, chunk gzip, unit/component, E2E keyboard/a11y e live integration su runner/stack dedicato;
- integration: event/API/schema/migration compatibility e consumer Brain-agent-UI; compose config e limiti;
- security/supply chain: SAST/dependency/container scan, SBOM, secret scan, findings con policy e eccezioni tracciate; gli scan informativi non si descrivono come bloccanti;
- packaging: MSI, deb, RPM se supportato, ipk se dichiarato, offline bundle, asset selftest/signature verify, clean-host lifecycle;
- deployment/restore: Compose smoke, Helm lint/render e runtime gate per HA; restore check verificabile;
- release: tutti i job necessari sono `needs` espliciti, niente retry/`continue-on-error` su gate; log e SHA immutabili, risultato riferito allo stesso commit.

Ogni unità ha test a livello adeguato; test saltati sono riportati col motivo e non conteggiati come pass. Nessun test mutativo su stack condiviso o host dell’utente senza autorizzazione specifica. Verifiche E2E devono puntare al build/commit corretto. Regressione flaky va riprodotta e corretta, non aggirata.

Gate finali GA: tutti i feature commitment Aegis inclusi hanno acceptance/evidenza o decisione esplicita di scope consentita dall’utente; security Critical/High gestiti; release matrix e docs coerenti; artifact validati; gate CI verdi; soak formale reale di 7 giorni con campioni giornalieri consecutivi e nessun buco richiesto dal runner, non compresso; 20 gate dispatch verdi consecutivi ove il checklist gate si applica; backup/restore e failover riportano RTO/RPO e topologia; firma/distribuzione a costo zero descritta senza ambiguità. GA non viene dichiarata finché un gate obbligatorio è in corso, fallito o non provato. I blocker esterni sono nominati, non aggirati con simulazioni.

## 5. Corsie implementabili e path ownership

| Corsia | Owner/path primari | Deliverable verificabile | Prerequisito / interfaccia |
|---|---|---|---|
| I0 Re-baseline e integrazione | solo coordinatore; piano, registry task, path condivisi assegnati | matrice claim-evidence, branch/worktree map, report conflitti | prima di assegnare task; non possiede l’implementazione degli altri |
| I1 Sensor health & event source | WS-S `aegis-agent/internal/{telemetry,kernel,networkscan,event}/`, pacchetti sensor, `aegis-ebpf`; singoli brief possibili in file disgiunti | enrollment/heartbeat/mode/freshness/failure + sensor evidence Windows/Linux | C2/C5 e agent WS-G; freeze schema gate seriale |
| I2 Agent reliability/lifecycle | WS-G path rimanenti in `aegis-agent/**` secondo C9 | retry, outage/spool, hard kill/recovery, secrets/update/uninstall | dipende da campi heartbeat e confini WS-S/WS-R |
| I3 Detection/SentinelX/OSINT | WS-DT `aegis-brain/app/rules/**` e servizi detection; SentinelX solo file assegnati esplicitamente | baseline per regola, enrich/verdict/provenance, corpus/evidenze | corpus/schema; coordinare API e C1/C3 |
| I4 SIEM/Brain ingest e case API | WS-A `aegis-brain/**` fuori carveout C9 | parsing/ingest, bounded queues, API lifecycle alert/case, retention | serializzare migrations e route registration |
| I5 Policy/remediation Brain | WS-N `app/services/policy/**`, API/model/infra assegnati in C9 | approval, TTL, provider, audit, rollback state | C11 e I6; nessuna modifica autonoma al device agent |
| I6 Flow producer e device applier | WS-R `aegis-agent/internal/{flow,capture,policyapply}/` | flow per OS, apply/rollback/hash/offline/reboot | C11, C2, endpoint disposable |
| I6b Deception/honeytokens | WS-H `aegis-agent/internal/guard/honeytoken/**`, Brain honeytoken services/API/models | detection `DECOY_ACCESS`, alert e remediation governata | schema C2, WS-N/WS-R; solo Aegis |
| I7 UI SOC | WS-U `frontend/**` con file E2E assegnati; niente backend | viste, grafici/timeline/log e flussi verificabili | API contracts congelati, UX test data/error |
| I8 Telegram | Brain notification service/tests e UI settings/E2E assegnati in task separati; owner coordinato | notification security/privacy/reliability, non decision-maker | C1/C8, RBAC; no overlapping backend/UI paths |
| I9 Packaging & CI/CD | WS-P `.github/workflows/**`, `packaging/**`, `deploy/**`, build scripts assegnati | artifact matrix, lifecycle clean host, Compose/Helm/airgap, signature verify | inputs operator, no secrets in fork workflows |
| I10 Evidence/test/release | WS-Q `docs/benchmarks/5.0/**` + evidence scripts; CI tests owned by path owner | raw reproducible evidence, test matrix, gate report | ogni lane consegna raw outputs; review separata |
| I11 Docs/operations | WS-D `docs/**` esclusi PLAN_5.0 e benchmarks; `README`, runbooks allocati | support matrix, install/operator docs, maintenance, honest claims | change in same task as behavior; links validated |

WS-H/honeytokens è un commitment Aegis già presente nei documenti di piano: è una corsia autonoma I6b, dipendente dal contratto WS-S e dalla remediation WS-N/WS-R, con i carve-out di C9. Kraken non è una corsia e non se ne esamina lo stato qui.

## 6. Verifica continua e definizione di “completato”

Per ogni task: prima/dopo test, diff limitato ai path assegnati, contratto compatibile, documenti/changelog/evidence aggiornati secondo owner, scansione di secrets/artefatti, raw output e command line archiviati, verdict del reviewer indipendente. Almeno una prova negativa/permesso/errore per i flussi sensibili. Nessuna metrica o percentuale senza metodologia e raw file.

Classi di prova: **static/build**, **unit**, **integration disposable**, **E2E su stack reale**, **host/privilege/hardware**, **soak wall-clock**. Il claim può dire soltanto il livello raggiunto. Ogni run evidenza include commit, data, immagine/package hash, OS/arch/version, CPU/RAM/disco/rete, comando esatto, stdout/stderr/JSON grezzo, risultato e cosa non prova.

Un task è chiuso solo se acceptance misurabili, test passati e link/evidenza esistono; `blocked` richiede input preciso, owner per ottenerlo senza spesa, workaround vietato se altera il claim, e impatto sulla GA. Un documento che ripete “done” senza indicare prove non chiude il gate.

## 7. Registro iniziale di gate Aegis da verificare

Questo è un backlog iniziale emerso dalla lettura statica, non un verdetto runtime definitivo. Ogni voce va verificata al commit finale:

1. **Resolve/remediation:** mismatch documentato tra stato incident `queued`, device `expired` e policy `rolled_back`; API resolve sembra poter chiudere senza avviare remediation. Verificare macchina a stati, retry/idempotenza, RBAC, audit, apply reale, rollback e verifica.
2. **Telegram:** prove end-to-end non sufficientemente indicate nel ledger consultato. Coprire token/configuration, test-send, delivery failure, privacy/log redaction, chat/user authorization e impossibilità di bypassare policy/resolve.
3. **SentinelX/OSINT:** già registrati motore, fonti e proposte; completare freshness/provenance/confidence, error handling/timeout/quote, privacy, fallback, test provider e corpus. Nessun “clean” per provider fallito.
4. **Sensors/agent:** ricontrollare status current e gate G2 hard kill live; WSL/eBPF, ETW privilege, recovery, spool limit/corrupt spool e update/uninstall su Windows/Linux; capability matrix per target.
5. **Detection e alert noise (priorità elevata):** il live check 2026-12-24 ha mostrato ripetizioni TCP-rate/CPU-RAM, port-sweep su loopback e alto numero di alert irrisolti nello stesso snapshot di sensori degradati/eventi persi. Questi sono candidati ad alto rischio di falsi positivi, non ground truth; acquisire ed etichettare i casi, includerli nel corpus negativo, misurare FP/precision per regola e correggere/deduplicare prima di ampliare le detection. Corpus lab disponibile non basta per claim produttivi; confermare corpus real operator-approved o limitare esplicitamente il claim.
6. **SIEM:** prove per ogni source/protocollo promesso, syslog parser→writer→GET, flood bounded e ingest lag; fixture negative, replay e retention; dichiarare fonti non supportate.
7. **UI:** status `WS-U done` non basta a provare matrix completa di error/empty/loading/permission/offline, Telegram, grafici, timeline heavy, mobile e accessibilità screen-reader/reflow. Nuovi E2E su code current.
8. **Policy/provider:** distinguere mock test da live endpoint; provare apply su device disposable, ruleset hash, reboot, TTL/rollback e operator rules untouched; provider cloud esterni solo se credenziali già disponibili, altrimenti support status limitato.
9. **CI:** ricontrollare workflow corrente: frontend lint/typecheck/build espliciti; gates security scan; full backend, Go matrix, E2E contro il commit candidato; migrations; artifact parity e release dependencies. Un green storico non è CI green sul tag.
10. **Package lifecycle:** disambiguare conservazione/rimozione di identità, spool e `ProgramData`; provare MSI elevato, deb e RPM se promesso, upgrade da release 4.3 pubblicata, rollback e uninstall. Separare “build” da “runtime tested”.
11. **Firma/distribuzione a zero spesa:** riconciliare checklist free-only/pilot con il commitment GA ampio; definire canale per Windows, avvisi di trust e amministrazione centralizzata senza promettere Store prima della prova; GPG/cosign/keyless/sidecar verificati per ogni asset.
12. **Deploy e HA:** compose single-node lifecycle; airgap host senza rete; Helm runtime; K8s multi-node/failover; host indipendenti, DB/Redis e storage; distinguere gate operativi da WSL drill.
13. **Maintenance/operations:** live monitoring alerts, backup e restore, retention, DR, incident runbooks, capacity/spool, update/rollback e support matrix. Dichiarare limiti RTO/RPO e non promettere SLA.
14. **Security/release:** ripetere security review su frozen commit; tutti i Critical/High chiusi o accepted formalmente; SBOM/provenance e firma coerenti; 7-day soak e gate giornalieri consecutivi completati sul candidato finale.

## 8. Domande decisionali successive, solo quando il dato non è nel repo

Non riaprire decisioni già approvate. Se la verifica trova ambiguità reale che cambia supporto o release, chiederla prima di promettere una feature. Questioni potenzialmente ancora dipendenti da input: disponibilità/permessi per host elevato Windows e Linux, host indipendente/cluster gratuito, corpus operativo autorizzato, credenziali provider OSINT/cloud, policy di rimozione dati dell’agent, e il canale di distribuzione Windows trusted disponibile senza costi. In assenza di input, descrivere il gate e il blocco; non assumere disponibilità.

## 9. Documenti e fonti operative

- `docs/PLAN_5.0.md`: scope e decisioni 5.0; questo piano definisce l’esecuzione aggiornata Aegis.
- `docs/PLAN_5.0/CONTRACTS.md`: C1–C11, ownership e compatibilità.
- `docs/PLAN_5.0/STATUS.md`: ledger append-only; leggere i blocchi recenti e le note di correzione.
- Brief: `WS-S-sensors.md`, `WS-G-aegis-agent.md`, `WS-A-aegis-backend.md`, `WS-DT-detection.md`, `WS-N-network-visibility.md`, `WS-R-flow-visibility.md`, `WS-H-honeytokens.md`, `WS-U-frontend.md`, `WS-P-packaging.md`, `WS-Q-evidence.md`, `WS-D-docs.md`, `WS-SA-security-aegis.md`.
- `docs/RELEASE_CHECKLIST_5.0.md`, `docs/PRODUCTION_VALIDATION.md`, `docs/HA.md`, `docs/PACKAGING.md`, `docs/OPERATIONS.md`, `docs/THREAT_MODEL.md`, `docs/DOCS_MAP.md`.

Tutte le istruzioni storiche che dirigono il merge su `dev` o `main` sono superate per questo progetto. Dal 2026-12-28 l’integrazione progressiva locale in `dev` è autorizzata per il lavoro verificato e tracciato; `main`, push remoto, tag e deploy restano esclusi.
