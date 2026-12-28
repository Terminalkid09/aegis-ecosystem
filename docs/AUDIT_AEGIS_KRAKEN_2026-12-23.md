# Audit Aegis / Kraken — 23 dicembre 2026

## Esito esecutivo

**Verdetto: NO-GO per una dichiarazione di produzione generale oggi; candidato 5.0 promettente per pilot controllato, subordinato alla chiusura dei gate e alla verifica delle criticità qui elencate.** Il repository contiene lavoro sostanziale e recente: il ledger documenta test backend, Kraken, agent, Playwright, packaging, prove di throughput e un nuovo flusso firewall/DNS. Queste prove non equivalgono a una release finale approvata: la checklist 5.0 contiene 36 caselle non selezionate, il soak di sette giorni è ancora in corso e la branch locale non è stata sottoposta a CI remota sul suo HEAD.

Un rischio ad alta priorità è il controllo mTLS strict: la funzione che dovrebbe rifiutare l’avvio senza mTLS è decorata come context manager, ma viene chiamata come funzione ordinaria. Il controllo non viene quindi eseguito. Sono inoltre presenti un difetto nel trattamento della DLQ, un percorso di aggiornamento agente che risulta staged ma senza un consumer di applicazione identificato, un test eBPF che non propaga il fallimento al codice di uscita e rischi di esposizione dei segreti nella configurazione Helm.

**Stato Git finale:** branch locale `5.0/integration-w3-w4`, HEAD `b70e649`, 58 commit avanti rispetto al tracking remoto; working tree ripristinata pulita. Nessun merge, push, tag o modifica intenzionale al progetto è stato eseguito. Il rapporto è stato scritto fuori dal repository.

## Ambito e metodo

La ricognizione ha coperto il repository da 1.407 file tracciati, con analisi statica suddivisa in sette aree: Brain, Kraken, agente Go/eBPF, frontend, delivery/CI/Helm, documentazione e Git/GitHub. Sono stati esaminati anche i report privati autorizzati e i documenti della roadmap 5.0. I findings sotto riportati distinguono codice osservato, evidenza storica registrata nei documenti e inferenze che richiedono una prova runtime.

In `docs-private/` sono stati letti i report e le guide di progetto, oltre ai due log di sessione più piccoli. L’archivio `freebuff-chat-2026-11-12T16-14-13.150Z.md` è un transcript di circa 74 MB e 1,22 milioni di righe: ne sono stati controllati solo dimensione, struttura e conteggi aggregati di marcatori; non ne è stata fatta una lettura semantica completa. Non è stato trattato come fonte canonica. I file locali con nomi compatibili con credenziali o chiavi sono stati rilevati soltanto per nome/stato; i loro contenuti non sono stati letti né copiati nel rapporto.

Lo stack che l’utente indicava come già attivo non è stato ispezionabile. I controlli locali di Docker/CIM e dei processi/porte non hanno dato accesso allo stack Aegis/Kraken. Non sono stati avviati, ricreati o riavviati container. Non sono stati eseguiti test Python o E2E in questa sessione perché l’eseguibile del virtualenv ha restituito Accesso negato. Questo limita la verifica runtime del commit corrente.

## Stato del progetto e architettura

Aegis è un ecosistema composto da backend FastAPI/PostgreSQL/Redis, agente Windows/Linux in Go, sensori eBPF, frontend React/Vite/TypeScript, packaging e chart Helm. Kraken è un servizio Python separato nel monorepo, con componenti deception/lab, API e UI proprie e integrazione verso Aegis. La separazione dei processi e dei confini di rete è preferibile a fondere il codice Kraken nel Brain: mantiene distinto il dominio di rischio del deception lab.

Il piano 5.0 mostra progressi concreti oltre la vecchia roadmap: flussi `NETWORK_FLOW`, correlazione DNS/firewall e SentinelX sono stati collegati; le policy firewall/DNS possono essere proposte e approvate; sono state registrate prove per packaging Kraken, profili air-gapped, UI, Time Machine e un lab Kraken multi-host nativo. Resta da separare in modo visibile la maturità dei diversi livelli: telemetria e detection, proposta di policy, applicazione effettiva sull’host, supporto router e prova su infrastruttura indipendente.

| Area | Copertura dell’audit | Limite principale |
|---|---|---|
| `aegis-brain/` | API, servizi, startup/lifespan, schema eventi, consumer Redis, policy, test e migrazioni | Test Python non eseguibili in questa sessione |
| `services/kraken/` | API, profili, lab, integrazione, test e documenti privati | Nessuna suite Kraken ripetuta in questa sessione |
| `aegis-agent/` | Aggiornamento, ETW, configurazione, command path e test Go | Non è stata verificata l’applicazione dell’update dopo un riavvio reale |
| `aegis-ebpf/` | Script di test, contratto e fixture | Test eBPF kernel/live non eseguito qui |
| `frontend/` | Lint, build, permessi UI, stato auth e copertura E2E | E2E live e test mobile non ripetuti qui |
| Helm, Compose, CI, packaging | Chart/config, workflow e pipeline remota | Helm render e Compose runtime non rieseguibili nell’ambiente |
| `docs/`, `docs-private/`, Git | Roadmap, checklist, report storici, log Git e dati GitHub pubblici | Transcript privato da 74 MB non letto semanticamente |

## Findings prioritizzati

### F-01 — Il controllo `ENTERPRISE_STRICT` per mTLS non viene applicato

**Severità: Alta. Confidenza: alta.** In `aegis-brain/app/main.py:52-63`, `enforce_enterprise_strict` è una funzione sincrona decorata con `@asynccontextmanager`. Il lifespan la chiama direttamente a `main.py:118`, senza entrare nel context manager. In questo uso la funzione restituisce un oggetto context manager e il corpo che controlla `MTLS_MODE` non viene eseguito. La modalità strict può quindi avviare il Brain senza il rifiuto previsto. Questo contraddice il commento “rifiuto esplicito all’avvio” e il requisito di fail-closed della configurazione enterprise.

**Raccomandazione:** rendere il controllo una normale funzione di validazione sincrona, oppure invocare correttamente un context manager se è davvero necessario; aggiungere test che dimostrino sia il rifiuto quando strict è attivo e mTLS non è required, sia l’avvio quando la configurazione è corretta. La verifica va fatta sullo stesso commit candidato alla release.

### F-02 — Un evento in errore resta nella lista `processing` dopo l’invio in DLQ

**Severità: Media. Confidenza: alta.** In `aegis-brain/app/services/redis_consumer.py:43-47`, un evento non elaborato viene copiato nella DLQ tramite `_to_dlq`, ma non è rimosso dalla lista `PROCESSING_LIST`. Al boot `_requeue_processing()` sposta gli eventi rimasti in processing alla coda normale (`redis_consumer.py:34-36,54-67`). L’evento può quindi essere riprocessato dopo essere già stato classificato come fallito e messo in DLQ, con duplicati o ripetuti side effect.

**Raccomandazione:** definire una transizione atomica processing→DLQ, includere l’ack del contenuto originale e testare crash/failure tra scrittura DLQ e rimozione dalla processing list.

### F-03 — L’update dell’agente viene verificato e messo in staging, ma non emerge l’applicazione al riavvio

**Severità: Alta. Confidenza: medio-alta.** `aegis-agent/internal/agent/agent.go:658-692` verifica firma, manifest e hash, scarica l’artefatto, chiama `Stage()` e sigilla lo stato. `aegis-agent/internal/update/manager.go:130-159` scrive lo stato `pending-restart`; `VerifyState()` è presente alle righe 179-203. Nel percorso esaminato non è stato individuato il codice che, al boot, verifica e applica il pacchetto staged. La nota di `Stage()` afferma che l’applicazione è differita al riavvio, ma la suite e i report recenti non forniscono una prova di upgrade end-to-end del package agente attraverso reboot.

**Raccomandazione:** prima di promuovere gli update remoti, dimostrare con test d’integrazione il ciclo staging→riavvio→verifica MAC/hash→applicazione→rollback, inclusi crash a ogni confine. Se il consumer esiste in un altro entrypoint o installer, documentarne il collegamento e la prova.

**Aggiornamento 2026-12-28 (`dev` `f9e1d36`):** F-03 risolto a livello di codice. `handleUpdate` ora esegue `Apply`/`StageForHelper`, `BootRecover` gira nel `main` dell'agente prima del loop, `MarkHealthy` conferma hash e versione runtime dopo il primo heartbeat e `update_helper` gestisce il swap Windows del servizio. Test: `go test ./...` agente exit 0 su Windows (incluso `internal/update` 13 test: firma, allowlist, downgrade/replay, apply/boot recovery, rollback tamper, health limit, mismatch versione, helper stage/apply/cancel) e stesso binario test Linux in container disposable exit 0. Dettagli e limiti in `docs/UPDATE_SECURITY.md`. **Residuo NOT TESTED:** sostituzione reale del servizio Windows elevato e riavvio fisico/VM (Linux systemd reale); il finding resta aperto per il gate GA finché quel test non è fatto.

### F-04 — Lo script eBPF segnala `FAIL` senza restituire un exit code non-zero e modifica la fixture golden

**Severità: Media. Confidenza: alta.** `aegis-ebpf/test-ebpf.sh` imposta `FAIL=1` in caso di controlli falliti (`righe 32-56`), ma termina con una stampa `EBPF_TEST_FAIL` e non esegue `exit "$FAIL"` (`righe 59-61`). La pipeline può registrare il test come riuscito nonostante la parola `FAIL`. Inoltre la riga 57 accoda un evento live a `/src/tests/golden.jsonl`, rendendo il test non read-only e potenzialmente alterando il dato usato dai test successivi.

**Raccomandazione:** restituire esplicitamente l’exit code e confrontare gli eventi con una fixture temporanea o un output separato; la fixture di test non deve essere scritta dal test live.

### F-05 — Il chart Helm può esporre credenziali tramite URL e ConfigMap

**Severità: Media. Confidenza: alta.** Nei template `charts/aegis/templates/_helpers.tpl` e `configmap.yaml` alcune credenziali risultano interpolate in URL di connessione e ConfigMap. ConfigMap non è un secret store e può essere leggibile da soggetti che non dovrebbero vedere password. Le URL possono inoltre finire in log, output di rendering o diagnostica.

**Raccomandazione:** usare Kubernetes Secret o un secret provider esterno, montare i valori separatamente e costruire le URL solo nel container. Eseguire `helm lint`, `helm template` con valori fittizi e test statici che impediscano la presenza di credenziali renderizzate in ConfigMap.

### F-06 — Percorso ETW dell’MSI e default runtime non allineati

**Severità: Media. Confidenza: alta.** `aegis-agent/internal/config/config.go:264-265` definisce un path runtime predefinito che non coincide con il path installato dal packaging Windows in `packaging/windows/aegis-agent.wxs:61-65`. Un’installazione standard potrebbe non trovare o non avviare l’helper ETW. La limitazione relativa a sessioni ETW stale dopo la terminazione forzata dell’agente è inoltre documentata nel ledger 5.0.

**Raccomandazione:** ricavare il percorso dal root installazione/configurazione, aggiungere un test di packaging che installi il pacchetto e verifichi la risoluzione dell’helper e un test di recupero di una sessione ETW orfana.

### F-07 — Permessi UI con `pointer-events-none` non eliminano l’accesso da tastiera

**Severità: Media. Confidenza: medio-alta.** Il `PermissionGate` del frontend applica una disabilitazione visiva/pointer senza rimuovere i controlli dal tab order né usare `disabled`/`aria-disabled` in modo coerente. Un utente può raggiungere con Tab o invocare da tastiera azioni nascoste o disabilitate nell’interfaccia. Questo finding riguarda l’esperienza e il controllo UI: non è prova di bypass dell’autorizzazione sul backend.

**Raccomandazione:** bloccare i comandi anche da tastiera e verificare che ogni endpoint esegua l’autorizzazione server-side; aggiungere test E2E per ruoli e navigazione tastiera.

### F-08 — Divergenze di configurazione e comportamento nel servizio Kraken

**Severità: Media. Confidenza: media.** L’audit statico ha rilevato una divergenza tra mapping porte del Compose standalone e profilo `smb-ad`, nonché punti da verificare su `save_topology`, checkpoint `redteam-range` a zero e refresh degli eventi del lab non-live. Le note del ledger più recente documentano progressi e test sul runtime nativo, ma anche che l’evidenza locale non copre ancora piena fedeltà dei protocolli, backend Docker-network completo e persistenza affidabile in caso di shutdown abrupt. Il sospetto relativo a FXP FTP resta un rischio da provare, non una vulnerabilità confermata.

**Raccomandazione:** testare separatamente profili standalone e integrati, stop/crash del lab, salvataggio e ricaricamento della topologia e aggiornamento degli eventi live. Documentare con chiarezza quali protocolli sono simulati e quali sono implementazioni reali.

### F-09 — Impronte di stato utente persistito possono precedere il refresh dell’autenticazione

**Severità: Bassa-media. Confidenza: media.** Il frontend può mostrare temporaneamente contenuti derivati dallo stato utente persistito prima che l’autenticazione venga nuovamente verificata. Non è stata osservata evidenza di bypass server-side. È un rischio di UI/UX e potenziale confusione tra sessione stale e sessione valida.

**Raccomandazione:** invalidare lo stato persistito all’avvio fino alla risposta auth, mostrare uno stato neutro e coprire il caso con test di sessione scaduta.

### F-10 — Segnali di file locali sensibili da tenere fuori da commit e release

**Severità: Media come igiene operativa; nessuna esposizione confermata.** Sono stati identificati per nome percorsi locali di tipo `.env`, backup, `LAB_CREDENTIALS.txt`, `device.key`, `secret.json` e `token.json`. I contenuti non sono stati letti. Il riscontro non prova che i segreti siano stati committati o divulgati.

**Raccomandazione:** controllare regole `.gitignore`, storia Git e manifest degli asset/release con scanner automatico; ruotare qualsiasi credenziale se la scansione di un operatore dovesse rilevarne una pubblica.

## Test ed evidenze di qualità

### Eseguiti in questa sessione

| Comando/controllo | Esito | Interpretazione |
|---|---|---|
| `git diff --check` | Exit 0 | Nessun problema whitespace nel diff verificato |
| `cd frontend && npm run lint` | Exit 0, 0 errori, 5 warning | Lint superato con warning; non è un risultato senza warning |
| `cd frontend && npm run build` | Exit 0 | TypeScript/Vite build superata; warning Vite relativo a `__dirname` |
| `cd aegis-agent && go test ./...` | Exit 1 | Quasi tutti i package passano; falliscono `TestWindowsTCPTableSeesLiveConnection` per errore 5/GetExtendedTcpTable e `TestWindowsSearchIndexerExclusion` per accesso negato alla policy Registry. Entrambi sono vincoli dell’ambiente non elevato; la suite non è verde |
| Python test suite / E2E / Compose / rebuild stack | Non eseguiti | Python del virtualenv e Docker non accessibili; stack non ispezionabile |
| Git status dopo cleanup | Pulito, branch avanti 58 | L’unico `.manus/` non tracciato creato dal workflow è stato rimosso |

### Evidenze registrate nel ledger locale

`docs/PLAN_5.0/STATUS.md` registra per il 22 dicembre Brain **1.073 passati e 8 skipped**, Kraken **178 unitari + 46 integration passati**, 25 package Go senza failure e Playwright **46 passati, 2 skipped**. Sono numeri riportati dal ledger e accompagnati da percorsi raw. Non sono stati rieseguiti in questa sessione.

Il ledger registra inoltre un gate di carico da 60 minuti: **4.914,5 eventi/s**, **98,29%** del target, p95 **342 ms**, zero rifiuti/duplicati/errori, in una VM QEMU/KVM dentro WSL2. Il drill di failover ha misurato RTO script-level di 3 secondi e nessun evento perso, ma ha usato due namespace sullo stesso kernel WSL2. Non equivale a failover su host fisici o servizi gestiti.

La qualità UEBA non supporta ancora un claim di rilevamento in produzione. Il replay LANL è esplicitamente diagnostic-only: il ledger riporta precisione 2,14%, recall 6,90% e F1 3,27% per il corpus multi-sorgente. Il campione benigno è sottocampionato e parte delle etichette deriva da finestre temporali. Il README e il materiale commerciale non dovrebbero presentarlo come detection rate reale.

## Documentazione, roadmap e completezza

### Fonti recenti e gate

- `docs/RELEASE_CHECKLIST_5.0.md` contiene **36 caselle non selezionate e nessuna selezionata**. Il documento dice esplicitamente che una casella non spuntata è un gate aperto. Tra i gate: run finale su checkout pulito, suite completa, prove pacchetti su host puliti, verifica firme, prove offline e firma della release.
- `docs/PLAN_5.0/STATUS.md` ha blocchi fino al 23 dicembre, ma la tabella Summary all’inizio si ferma agli aggiornamenti del 19 dicembre. È quindi un ledger utile a livello di singolo blocco, ma il riepilogo è indietro rispetto al corpo.
- `docs/PLAN_5.0/ACTION-PLAN-REMAINING.md` è riscritto al 16 dicembre. La sua matrice “0/7” Kraken, “0/9” policy e gli altri conteggi non riflettono i blocchi recenti su UI, lab nativo, SentinelX e packaging. Va rigenerata o marcata chiaramente come fotografia storica.
- Il soak formale è iniziato il 21 dicembre e il ledger fissa la fine attesa al 28 dicembre alle 12:24 UTC. Al 23 dicembre non è ancora una prova conclusa.
- I report storici in `docs-private/` — fra cui `AEGIS_BRAIN_COMPLETION_REPORT.md`, `TEST_REPORT.md`, `AEGIS_TEST_REPORT.md` e `VALIDATION_REPORT.md` — descrivono snapshot di giugno/luglio e usano formule come “production ready” o “fully operational”. Alcuni elenchi “next steps” e test E2E saltati compaiono nello stesso materiale. Non sono una base valida per lo stato attuale.
- `docs-private/Audit_manus.md` (14 settembre) raccomandava un conditional pass per pilot e no-go produzione per default permissivi, esecuzione script nei playbook, mTLS opzionale, retention e scansione dipendenze Java. Questi finding storici vanno riconciliati con `docs/SECURITY_REVIEW_5.0.md` e con il codice corrente; questo audit non li assume automaticamente ancora aperti.
- `docs-private/codex_refactor.md` descrive difetti di Compose, Redis, migrazioni, auth, UI e NodeTrace di una fase precedente. Parte delle issue è stata affrontata; il documento mantiene attività residue ma non va usato come stato corrente senza una tabella di chiusura.

### Feature reali e residui da comunicare con precisione

Il piano del 5.0 non è più soltanto una lista di idee. Il ledger del 22–23 dicembre riporta policy firewall/DNS, detection su `NETWORK_FLOW`, SentinelX, un lab Kraken nativo, un percorso Kraken→Aegis testato, packaging dedicato, offline Compose, redesign UI e Time Machine. La maturità rimane però disomogenea:

- **Policy firewall/DNS:** la generazione di proposte e l’integrazione con segnali rete sono documentate e provate in lab; applicazione reale su endpoint/router e connettori cloud non hanno evidenza di produzione completa.
- **Packet Capture:** sessione limitata e upload/download sono implementati secondo il ledger, ma il flusso live completo con agente arruolato è indicato come non eseguito/skipped.
- **Kraken:** il lab nativo ha prove di funzionamento e packaging; persistenza dopo arresto abrupt e piena fedeltà/backend Docker-network restano parziali. La detonation CAPEv2 è stata osservata in una VM di lab il 20 dicembre, ma non è stata ripetuta il 23 e non sostituisce una prova su ambiente di produzione.
- **UEBA:** l’integrazione e il replay dataset sono reali; il risultato corrente è diagnostico e lontano da una dimostrazione di qualità di rilevamento utile al cliente.
- **Kubernetes/HA:** esistono chart e prove Helm/kind documentate. Il cluster 3 nodi e il failover con host indipendenti/servizi gestiti restano aperti.
- **Update agente:** la verifica e lo staging sono implementati; il consumer boot/apply richiede una prova end-to-end o una chiusura del finding F-03.

## Git e GitHub remoto

I dati GitHub qui sotto sono una fotografia della consultazione remota associata all’audit, non un aggiornamento continuo.

| Ramo remoto | SHA osservato | Stato |
|---|---|---|
| `main` | `0c92ce5` | Default branch, protetta |
| `dev` | `b04d798` | Protetta |
| `5.0/w3-closure` | `841171d` | Non protetta |
| `5.0/integration-w3-w4` | `80e38a4` | Non protetta; il checkout locale è a `b70e649`, 58 commit avanti rispetto al tracking remoto |

I tag e le release pubbliche arrivano a **v4.3.0 del 24 novembre 2026**. Non è presente un tag locale `v5.0.0`. La v4.3.0 ha 70 asset secondo il riferimento della checklist, dato da usare come baseline per il conteggio del prossimo rilascio.

- [Repository pubblico](https://github.com/Terminalkid09/aegis-ecosystem)
- [Branch GitHub](https://github.com/Terminalkid09/aegis-ecosystem/branches/all)
- [Tag GitHub](https://github.com/Terminalkid09/aegis-ecosystem/tags)
- [Release GitHub](https://github.com/Terminalkid09/aegis-ecosystem/releases)
- [PR #50 — Wave 3 closure](https://github.com/Terminalkid09/aegis-ecosystem/pull/50): aperta verso `dev`, 10 commit, 111 file, mergeability `clean`, nessuna review formale; il body elenca soak, secrets e audit come gate.
- [PR #51 — integrazione 5.0](https://github.com/Terminalkid09/aegis-ecosystem/pull/51): aperta verso `dev`, 76 commit, 511 file e circa 196 mila aggiunte; mergeable ma con stato `unstable`, senza review formale. La branch locale è ancora oltre lo SHA remoto osservato.
- [Workflow remoto 50860146673](https://github.com/Terminalkid09/aegis-ecosystem/actions/runs/50860146673) e [workflow remoto 50860151715](https://github.com/Terminalkid09/aegis-ecosystem/actions/runs/50860151715): gli ultimi job osservati per lo SHA remoto `80e38a4` del 21 dicembre includevano un fallimento Brain integration e un fallimento Kraken lint. Il packaging endpoint non-production passava; job di firma/release production risultavano skipped. Queste run non validano i 58 commit locali successivi.

Le note GitHub riportavano **0 stelle e 0 fork** alla consultazione. È una metrica puntuale, non una valutazione della qualità o del potenziale. Nessun merge, push, tag o release è stato effettuato durante questo audit. PR e branch restano soggetti alle regole del progetto.

## Prontezza produzione

| Gate | Stato al 23 dicembre |
|---|---|
| Smoke/build UI | Lint/build locale verdi; 5 warning lint nel run corrente |
| Backend e test Python sul checkout corrente | Non ripetuti qui; interpreter non accessibile |
| Go suite nel run corrente | Fallita per due restrizioni del Windows non elevato; non dichiarabile verde |
| E2E live nel run corrente | Non eseguito; esistono risultati recenti nel ledger, non rieseguiti |
| Stack attivo Aegis/Kraken | Non ispezionato; Docker/CIM inaccessibili |
| Helm/Compose | Non validati in esecuzione in questa sessione; il ledger contiene prove storiche di rendering/config |
| mTLS strict e DLQ | Finding statici da correggere/verificare prima di una promozione |
| Release checklist | 36 caselle non selezionate |
| Soak 7 giorni | In corso fino al 28 dicembre secondo il ledger |
| CI pubblica per HEAD locale | Assente; le run viste erano su uno SHA remoto precedente |
| Review/merge PR | Nessuna review formale osservata; PR aperte |

## Piano raccomandato

### Prima della release candidate

1. Correggere e testare il gate mTLS strict e la transizione processing→DLQ.
2. Dimostrare update agente staging/apply/rollback con test di riavvio e stato corrotto.
3. Far fallire davvero `test-ebpf.sh` quando una probe non è acquisita; togliere la mutazione della fixture golden.
4. Eliminare password da ConfigMap e URL renderizzate; aggiungere test Helm contro regressioni.
5. Chiudere il mismatch ETW MSI/runtime e provare la sessione ETW dopo kill/restart.
6. Riconciliare `STATUS.md` Summary, `ACTION-PLAN-REMAINING.md`, checklist release e report privati storici con una sola dashboard di stato.
7. Eseguire la suite Brain/Kraken/Go/frontend/E2E su un checkout pulito del commit candidato e collegare tutti gli output raw.
8. Completare soak fino al 28 dicembre, review indipendenti delle PR e gate di firma/packaging. Non pubblicare un tag prima del completamento.

### Per visibilità GitHub e credibilità tecnica

La crescita di stelle e attenzione dei recruiter non si ottiene con una promessa di prodotto enterprise. Serve una pagina pubblica che renda immediato ciò che funziona e ciò che è ancora pilota.

- Rendere il README breve e verificabile: demo clip, diagramma di architettura, installazione in pochi comandi, matrice supporto per OS/router e collegamento al threat model.
- Pubblicare un “5.0 pilot” con release notes che separino *provato*, *non provato*, *input richiesto all’operatore* e *non supportato*. Allegare checksum, SBOM, firme e manifest asset.
- Presentare benchmark con comando, host, SHA, raw output, limiti e confronto riproducibile; non usare il replay UEBA attuale come claim di precision/recall.
- Mantenere una licenza esplicita (`LICENSE` è presente nel checkout), `SECURITY.md`, contribution guide, issue/PR template e roadmap pubblica coerente. Non promettere supporto per router commerciali stock senza un target hardware/firmware provato.
- Creare un percorso “first issue” e task piccoli: test Windows ETW, fixture eBPF, parser Kraken, doc coverage. Questo converte l’interesse in contributi osservabili.
- Usare la demo registrata nel repository solo se riflette il commit taggato; automatizzare la cattura o legarla all’artefatto di release.
- Non comprare stelle né usare engagement artificiale. Pubblicare una release che si installa e un report di benchmark riproducibile vale più di badge non supportati.

## Fonti e riferimenti

Fonti locali principali: `docs/RELEASE_CHECKLIST_5.0.md`, `docs/PLAN_5.0/STATUS.md`, `docs/PLAN_5.0/ACTION-PLAN-REMAINING.md`, `docs/SECURITY_REVIEW_5.0.md`, `docs/SECURITY_REVIEW_KRAKEN_5.0.md`, `docs/benchmarks/5.0/`, `docs/RELEASES.md`, e i report privati nominati nella sezione documentazione. Riferimenti di codice sono indicati nei singoli finding.

Fonti remote: [GitHub repository](https://github.com/Terminalkid09/aegis-ecosystem), [branches](https://github.com/Terminalkid09/aegis-ecosystem/branches/all), [tags](https://github.com/Terminalkid09/aegis-ecosystem/tags), [releases](https://github.com/Terminalkid09/aegis-ecosystem/releases), [PR #50](https://github.com/Terminalkid09/aegis-ecosystem/pull/50), [PR #51](https://github.com/Terminalkid09/aegis-ecosystem/pull/51), [workflow 50860146673](https://github.com/Terminalkid09/aegis-ecosystem/actions/runs/50860146673), [workflow 50860151715](https://github.com/Terminalkid09/aegis-ecosystem/actions/runs/50860151715).

## Limiti espliciti

Lo stack vivo non è stato ispezionato né ricostruito. Python, E2E, Kraken tests, Docker Compose runtime e Helm non sono stati rieseguiti in questa sessione. La suite Go corrente ha due fallimenti dovuti a restrizioni ambientali e non è verde. I test e benchmark del 22–23 dicembre sono citati come evidenze annotate nel ledger, non come esecuzioni di questa sessione. Non è stata dichiarata la production readiness.

## Supplemento UI Aegis — 24–25 dicembre 2026

Successivamente all’audit statico del 23 dicembre è stata ispezionata in sola lettura la UI live Aegis su `http://127.0.0.1:13000/`. Il riscontro e i limiti sono registrati in [`benchmarks/5.0/ui-audit.md`](benchmarks/5.0/ui-audit.md) e nel ledger [`PLAN_5.0/STATUS.md`](PLAN_5.0/STATUS.md): lo snapshot Triage mostrava alert ripetuti, inclusi port-sweep su `127.0.0.1`, insieme a sensori degradati ed eventi persi; gli esempi sono candidati prioritari a falsi positivi e a telemetria non attendibile, non una classificazione ground-truth di tutti gli alert. La UI non forniva abbastanza evidenza per convalidarli come attività malevola. Il piano Aegis è stato aggiornato per rendere la riduzione e misurazione dei falsi positivi un gate esplicito prima di ampliare il volume detection. Questa osservazione successiva non cambia retroattivamente metodo o risultati dell’audit statico del 23 dicembre.
