# SentinelOps — Relatório de remediação e revalidação de segurança

**Data:** 15/09/2026 (atualizado após a passagem final de endurecimento e validação) · **Base:** auditoria original na revisão `5c3a36e` (`relatorio-auditoria-seguranca.pdf`, mantido sem alterações como registro histórico) · **Revisão validada:** a ponta do branch `main` após os commits listados na seção 8.

Este relatório substitui a leitura do relatório original apenas no que diz respeito ao estado atual. O original continua correto sobre o que foi observado naquela revisão e não foi reescrito.

## 1. Resumo

A auditoria original encontrou 8 achados (F1–F8) e declarou vários mecanismos como "revisados e sólidos" **sem executar as suítes de integração e ponta a ponta**, que exigem PostgreSQL e Redis reais. Esta segunda passagem corrigiu F1–F8 e executou todas as suítes contra PostgreSQL 16.14 e Redis 7.4.11 reais. Essa execução encontrou defeitos que a primeira passagem não tinha como ver, alguns em áreas que ela havia marcado como sólidas:

- **Um SSRF de severidade alta (F9)**: o parser de URL normaliza `[::ffff:127.0.0.1]` para `[::ffff:7f00:1]` antes da validação, e a validação só reconhecia a grafia com pontos.
- **Toda a camada de filas estava quebrada em produção**: o BullMQ rejeita IDs de job com `:` fora do formato de três partes, e os IDs de escalonamento, notificação e entrega de webhook tinham duas ou quatro partes. Nenhum escalonamento era agendado e criar um incidente com política de escalonamento respondia 500.
- Vários defeitos de concorrência e confiabilidade, descritos na seção 3.

Todos os defeitos listados foram corrigidos e cobertos por testes. A seção 6 lista, um a um, os testes que foram **executados com a proteção removida e falharam**; para os demais essa verificação não foi feita. Os dois riscos da seção 7 da versão anterior (rotação de chave de webhook e supressão de notificações dependente do BullMQ) foram resolvidos na passagem final (seção 5).

## 2. Situação dos achados originais (F1–F8)

| ID | Severidade original | Achado | Situação | Evidência |
| --- | --- | --- | --- | --- |
| F1 | Baixa | `GET /v1/jobs/queues` não escopado por organização | Corrigido | Commit `7d00ee2`; rota removida; `test/unit/app-module.spec.ts` exige 404 |
| F2 | Média | `/metrics` sem autenticação em produção | Corrigido | Commit `3ab3b94`; `METRICS_TOKEN` obrigatório em produção; `test/unit/env-validation.spec.ts`, `test/unit/operator-surfaces.spec.ts` |
| F3 | Baixa | Documentação OpenAPI pública em produção | Corrigido | Commit `3ab3b94`; `DOCS_TOKEN` obrigatório; mesmos testes |
| F4 | Média | `docker-compose.yml` com segredos fixos e `NODE_ENV=development` | Corrigido | Commit `c40adeb`; `test/unit/docker-compose.spec.ts` |
| F5 | Média | Proteção do seed dependente de `NODE_ENV` | Corrigido | Commit `7c0a67c`; guarda pelo host do banco; `test/unit/seed-guard.spec.ts` |
| F6 | Baixa | `/metrics` com `text/html` e rótulo não escapado | Corrigido | Commit `3ab3b94`; `text/plain; version=0.0.4` e `nosniff`; `test/unit/operator-surfaces.spec.ts` |
| F7 | Média | Rótulo `source` livre (explosão de cardinalidade) | Corrigido | Commit `96773df`; conjunto fixo; `test/unit/alert-source.spec.ts` (100% de cobertura) |
| F8 | Baixa | Logout revoga família sem verificar o dono do refresh token | Corrigido | Commit `1c926cd`; `test/integration/auth-sessions.spec.ts` (ver 3.1) |

## 3. Defeitos novos encontrados e corrigidos

### 3.1 Segurança

| ID | Severidade | Defeito | Correção | Teste |
| --- | --- | --- | --- | --- |
| F8 | Baixa | Qualquer usuário autenticado com o refresh token de outro usuário encerrava a sessão dele, inclusive entre organizações | Posse verificada pelo principal autenticado (claim `sub` assinado e linha da sessão); `user_id` no `WHERE`; token inválido, expirado, revogado ou alheio responde 204 sem efeito; só revogação real é auditada | 13 casos em `auth-sessions.spec.ts`: própria sessão, outro usuário (outra organização e mesma organização), token rotacionado alheio, inválido, adulterado, sem autenticação, expirado, idempotência, logout concorrente, refresh após logout, várias sessões, logout-all |
| F9 | **Alta** | SSRF: `http://[::ffff:127.0.0.1]/` e `http://[::ffff:169.254.169.254]/` passavam pela validação porque a URL é normalizada para a forma hexadecimal | Endereços classificados pelo valor numérico de 128 bits; bloqueio de IPv4-compatível, NAT64, 6to4, Teredo, site-local, documentação, descarte e tudo fora de `2000::/3`; ponto final removido antes da lista de hosts | `test/unit/url-safety.spec.ts` com URLs cruas em todas as grafias (hex, decimal, octal, percent-encoding, formas curtas) |
| S1 | Média | Access token continuava válido por até toda a sua vida após logout-all ou reset de senha, se emitido nos ~2 s anteriores (folga necessária pela resolução de segundos do `iat`) | Access token vinculado à sessão (`sid`), verificada a cada requisição | `auth-sessions.spec.ts` (logout-all, reset de senha, logout invalida o access token da sessão) |
| S2 | Média | Corrida logout × refresh deixava viva a sessão filha criada pelo refresh | Serialização por linha do usuário: rotação com `FOR SHARE`, revogação com `FOR UPDATE` | Corrida repetida 10 vezes em `auth-sessions.spec.ts` |
| S3 | Média | Convidar um e-mail já cadastrado criava a membership sem consentimento; o administrador obtinha o `userId` e podia acionar a pessoa por escalonamento | Convite pendente que só o dono da conta aceita ou recusa (`/v1/invitations`), expira em 7 dias | 9 casos em `test/integration/memberships.spec.ts`, incluindo aceite por terceiro, API key, expirado e aceite concorrente |
| S4 | Baixa | Refresh trocava silenciosamente um usuário multi-organização para a organização mais antiga | `sessions.organization_id`; refresh mantém a organização; token com organização diferente da sessão é rejeitado | 5 casos em `memberships.spec.ts` |

### 3.2 Correção e confiabilidade

| ID | Defeito | Correção | Teste |
| --- | --- | --- | --- |
| R1 | Cliente Redis criado sob demanda com `enableOfflineQueue=false`: o primeiro comando após cada boot falhava (rate limiter abria, readiness acusava Redis fora) | Conexão aguardada no `onModuleInit`, com limite de tempo | Suítes de integração (antes falhavam em `resetRedis`) |
| R2 | Prisma e Redis fechados em `onModuleDestroy`, antes de os workers drenarem | Workers drenam em `beforeApplicationShutdown`; conexões fecham em `onApplicationShutdown` | `queues.spec.ts`: job em andamento concluído e gravado durante o shutdown |
| R3 | Entrega de webhook para hostname falhava no Node 24 (`Invalid IP address: undefined`): o `lookup` fixado não respondia ao formato `{ all: true }` | `lookup` responde em array quando solicitado | `test/unit/pinned-http-client.spec.ts` com sockets reais |
| R4 | Timeout de webhook era só ociosidade de socket; receptor lento em gotejamento prendia o worker | Prazo total da requisição | `pinned-http-client.spec.ts` (receptor que envia 1 byte a cada 100 ms) |
| Q1 | **IDs de job inválidos para o BullMQ** (`escalate:`, `notify:`, `stale:`, `deliver:`): nenhum escalonamento nem notificação era enfileirado; criação de incidente com política respondia 500; webhooks só saíam pela re-fila horária | `src/jobs/job-id.ts`, único construtor de IDs | `queues.spec.ts` faz `add()` real com cada formato; `test/unit/job-id.spec.ts` |
| Q2 | Relay do outbox marcava falha por outra conexão enquanto a própria transação segurava o lock da linha: o lote travava até o timeout e era desfeito | `markFailed` recebe a transação | `queues.spec.ts` (evento envenenado) |
| Q3 | Entrega esgotada ficava `PENDING` e a varredura a re-enfileirava para sempre | Última tentativa marca `FAILED` | `queues.spec.ts` |
| Q4 | Jobs de entrega sem `organizationId`: dead letters invisíveis ao tenant em `/v1/jobs/failed` | Payload do job inclui a organização; ID determinístico único | `queues.spec.ts` (dead letter listado e reprocessado com sucesso) |
| Q5 | Escalonamento avançava o nível antes de gravar os efeitos; uma nova tentativa após falha parcial se achava duplicata e ninguém era acionado | Avanço, timeline e outbox na mesma transação; retomada idempotente | `queues.spec.ts` (job duplicado; retomada após falha parcial coberta por Q5b, seção 5) |
| Q6 | Falha ao agendar escalonamento após o commit respondia 500; o cliente repetia com a mesma Idempotency-Key e criava incidente duplicado | Falha registrada e medida; varredura reagenda escalonamentos perdidos | `test/integration/redis-outage.spec.ts` |
| Q7 | Com Redis inacessível, `enqueue` e o shutdown ficavam pendurados indefinidamente (fila offline com tentativas ilimitadas) | Conexões de produtor com falha rápida, espera de prontidão limitada e timeouts | `redis-outage.spec.ts` (Redis que aceita TCP e nunca responde) |
| Q8 | Retry de job falho verificava e depois atualizava: retries concorrentes enfileiravam cópias | Atualização condicional antes de enfileirar, revertida se o enfileiramento falhar | `test/integration/failed-jobs.spec.ts` |
| D1 | 12 avisos de severidade alta no `npm audit` (multer, deepmerge-ts, mysql2, transitivos) | `overrides` para versões corrigidas; remoção de `@nestjs/bullmq` e `@nestjs/terminus`, nunca importados | `npm audit --audit-level=high`: 0 vulnerabilidades |

Menores: SNI não é enviado para URL com IP literal (RFC 6066); logs do Prisma passam pelo logger estruturado em vez de linhas soltas no stdout; CI passou a rodar `prisma validate` e a falhar em drift entre `schema.prisma` e as migrations (verificado introduzindo drift: saída 2).

## 4. Isolamento entre tenants (segunda passagem)

Revisados: incidentes, alertas, runbooks e versões, postmortems, webhooks e entregas, API keys, audit logs, políticas de escalonamento, jobs falhos, chaves de idempotência, usuários, memberships e convites, e o contexto de tenant em jobs, webhooks e outbox. Todas as leituras e escritas por ID levam `organizationId` no `WHERE` ou são precedidas por uma leitura escopada; IDs referenciados em corpos de requisição são verificados. Os problemas encontrados foram S3, S4 e Q4 acima.

Testes executados: `test/e2e/tenant-isolation.spec.ts` (leituras, escritas, referências cruzadas, listagens, credenciais de máquina), `test/integration/failed-jobs.spec.ts` (DLQ e audit log entre tenants, jobs de plataforma nunca expostos), `test/integration/memberships.spec.ts` e o teste de escopo de chaves de idempotência em `test/integration/idempotency.spec.ts`.

## 5. Passagem final de endurecimento (commits `cc87aa3`..`eaa2ab0`)

| ID | Tipo | Defeito | Correção | Commit / arquivos | Teste · falha sem a proteção? |
| --- | --- | --- | --- | --- | --- |
| T1 | Qualidade de teste | Corridas logout/logout-all/reset de senha × refresh usavam `Promise.all`; a de reset passava **com o lock removido** | Barreira de lock de linha (`test/helpers/pg-barrier.ts`) força a ordem perigosa e confirma a espera em `pg_stat_activity` | `cc87aa3` · `session-races.spec.ts` | Sim: com `lockUser` sem efeito, 3 falham; sem o claim condicional, refresh × refresh falha |
| N1 | Confiabilidade | Supressão de páginas duplicadas dependia da retenção de jobs pelo BullMQ e não cobria jobs concorrentes | Tabela `notification_deliveries` com chave única reivindicada antes do envio, liberada em falha, com lease | `07203ce` · `notification.worker.ts`, migration `20260916000000` | Sim: sem o claim, 3 envios (concorrência) e 2 envios (job esquecido) |
| N2 | Confiabilidade | Varredura de incidentes parados gravava o marcador antes de enfileirar; falha no enfileiramento = responsável nunca notificado | Enfileira antes do marcador | `07203ce` · `maintenance.worker.ts` | Não verificado por remoção |
| Q5b | Regressão | Retomada após falha parcial do escalonamento não tinha teste direto | Teste com falha injetada após o avanço do degrau | `07203ce` · `queues.spec.ts` | Sim: com a retomada desativada, a página não é enviada |
| W1 | Confiabilidade | Trocar `WEBHOOK_SIGNING_SECRET` tornava todos os segredos de endpoint indecifráveis | `WEBHOOK_SIGNING_SECRET_PREVIOUS`, re-cifragem na leitura e na varredura | `806c070` · `webhooks.service.ts`, `crypto.util.ts` | Sim: ignorando chaves antigas, falha de decifragem |
| W2 | Confiabilidade | Duas execuções da mesma entrega (job travado re-executado, replay de DLQ) enviavam duas vezes | Claim condicional com lease antes do envio | `806c070` · `webhook-dispatcher.service.ts` | Sim: claim incondicional envia 2 vezes |
| W3 | Confiabilidade | Segredo indecifrável deixaria a entrega presa em `DELIVERING` | Leitura do segredo dentro da contabilidade da tentativa | `806c070` | Sim: fora do `try`, a linha fica `DELIVERING` |
| RL1 | Observabilidade | Rate limiter em fail-open só registrava um log por requisição, sem métrica | `sentinelops_rate_limiter_fail_open_total`, log limitado a 1 por 10 s sem a chave | `9ee50a0` · `rate-limiter.service.ts` | Sim: sem o incremento, o teste de queda/recuperação falha |
| C1 | Segurança (config) | Produção aceitava credenciais padrão do banco, segredos de baixa entropia e `*` dentro da lista de CORS | Recusadas na validação de produção | `031f1bf` · `env.validation.ts` | Testes unitários novos; remoção não verificada |
| E1 | Segurança | Registro usava o balde do login (IP + e-mail): variar o e-mail renovava o orçamento de enumeração | Política própria por IP; convites limitados por usuário | `5c76702` · `rate-limit.guard.ts` | Sim: com a política antiga, 409 em vez de 429 |
| TI1 | Qualidade de teste | Filtro de alertas por incidente estrangeiro passava sem o escopo de tenant (incidente sem alertas) | Filtra pelo incidente que o alerta do outro tenant abriu | `a2649d9` · `tenant-isolation.spec.ts` | Sim: sem `organizationId` nas listagens de incidentes e alertas, ambos falham |
| T2 | Qualidade de teste | Corridas de retry de job falho e escalonamento duplicado dependiam de tempo | Barreira de lock de linha | `5fe0fe6` | Sim: sem a condição de status, 4 retries extras; sem a condição de progresso, 2 escalonamentos |
| B1 | **Produção** | `dist/main.js` não existia (entrypoint em `dist/src/`): a imagem e `npm start` não iniciavam | `rootDir` fixado, `prisma/` excluído, build não incremental | `f3db620` · `tsconfig.build.json` | Verificação no CI e na validação local |
| B2 | **Produção** | Worker iniciado por `main.js` não escrevia nenhum log (buffer do Nest só esvaziado no `listen`) | `attachLogger` esvazia o buffer | `f3db620` · `bootstrap.ts` | Sim: sem o flush, `bootstrap-logging.spec.ts` falha |
| CI1 | **CI** | As duas verificações de "falha fechada" do job `docker` usavam `if docker run ... \| tee log`; o GitHub executa passos como `bash -e` sem `pipefail`, então o `if` testava o status do `tee` (sempre 0) e o job **falharia em toda execução** mesmo com a aplicação recusando corretamente a configuração — e o job `docker-runtime` (`needs: docker`) nunca rodaria | `set -o pipefail` nos dois passos | commit após `5e43acd` · `.github/workflows/ci.yml` | Sim: os passos do workflow anterior, executados localmente com `bash -e` contra o mesmo `dist/main.js` (substituindo `docker run` por um shim que aplica só as variáveis `-e`), saíram com 1; com a correção saíram com 0 e os logs contêm as mensagens de recusa esperadas |
| CI2 | **CI** | A verificação de `.env` commitado fazia `if git ls-files \| grep ...`; uma falha do `git` virava "sem correspondência" e a verificação passava | Lista de arquivos obtida antes do `if`, onde `bash -e` falha o passo | `56affb2` · `.github/workflows/ci.yml` | Sim: o script executado sai com 0 neste repositório, 128 fora de um repositório e 1 com `.env` commitado |
| I1 | Confiabilidade | Falha ao registrar a conclusão de uma chave de idempotência era descartada em silêncio; a chave fica `IN_PROGRESS` e, com o lock vencido, um retry reexecuta a requisição sem nenhum rastro | Erro registrado com a consequência; falha ao liberar vira aviso | `5308310` · `idempotency.interceptor.ts` | Sim: com o `catch` silencioso restaurado, o teste falha |
| B3 | Segurança (config) | `.env.test` (limites 100000, alvos privados permitidos) era carregado em produção | Carregado só com `NODE_ENV=test` | `f3db620` · `config.module.ts` | `config-files.spec.ts` + execução do build (seção 6) |

Também: segunda revisão adversarial de SSRF com 48 URLs contra o validador real e DNS real — nenhum bypass; formas novas viraram testes, e um teste de socket falha sem o `lookup` fixado. Atomicidade do outbox e recuperação de relay interrompido ganharam testes (`37562a1`).

## 6. Validação — o que foi EXECUTADO (execução final, 15/09/2026, 12:51–13:08)

Ambiente: Windows 10, Node 24.20.0, **PostgreSQL 16.14** e **Redis 7.4.11** reais (binários portáteis locais). Banco de teste apagado e recriado antes da execução. Nada de mock para PostgreSQL ou Redis; `queues.spec.ts` usa BullMQ real com workers reais.

| Verificação | Resultado | Evidência |
| --- | --- | --- |
| Recriação do banco, `prisma validate`, `migrate deploy` (4 migrations), drift | PASS | saída 0 em cada passo; drift `--exit-code` 0 |
| Lint, formatação, typecheck, build, entrypoints, OpenAPI | PASS | saída 0; `dist/main.js` e `dist/worker.js` presentes |
| Unitários + cobertura | PASS | 439/439, 18 suítes, limites atendidos |
| Integração, execução 1 | PASS | 152/152, 14 suítes, 111 s (terminou 13:00:09) |
| Integração, execução 2 | PASS | 152/152, 96 s (13:00:19–13:01:56) |
| Integração, execução 3 | PASS | 152/152, 102 s (–13:03:39) |
| Integração, execução 4 | PASS | 152/152, 104 s (–13:05:23), sem travamento |
| Suítes de corrida repetidas (session-races, failed-jobs, webhooks, memberships) | PASS | 10 execuções, 45/45 em todas |
| Ponta a ponta | PASS | 73/73, 3 suítes |
| `npm audit --audit-level=high` | PASS | 0 vulnerabilidades |
| Build de produção executado localmente | PASS | ver abaixo |
| Integração, execuções 5 e 6 (verificação final) | PASS | 152/152 cada; 13:21:39–13:23:32 e 13:23:32–13:25:26; sem travamento |
| E2E e SSRF (verificação final) | PASS | E2E 73/73; `url-safety` + `pinned-http-client` 140/140 |
| Passos do job `docker` do CI, equivalentes locais | PASS | mesmos comandos e asserções contra `dist/main.js` sem Docker (ver CI1); **não é validação de imagem** |
| Validação final completa (banco recriado, 13:39–13:51) | PASS | validate/migrate/drift/lint/format/typecheck/build/entrypoints/OpenAPI saída 0; unitários 439/439; integração 153/153 em 3 execuções completas (13:40:53–13:42:37, 13:42:45–13:44:26, 13:44:26–13:46:08); E2E 73/73; audit 0; suítes sensíveis a concorrência (sessões, jobs falhos, webhooks, memberships, filas, idempotência, deduplicação de alertas) 86/86 em 5 execuções |
| Imagem Docker / `docker compose` | NOT EXECUTED | Docker e Podman não instalados |
| GitHub Actions | NOT EXECUTED | `gh` não instalado; nenhum push feito; nenhum workflow disparado |

A quarta execução de integração da sessão anterior **não terminou porque a sessão foi interrompida**; seu resultado permanece UNKNOWN e não foi contado acima. As quatro execuções desta validação terminaram normalmente, sem processos pendentes.

**Build de produção** (`node dist/main.js`, `NODE_ENV=production`, iniciado a partir de um diretório contendo apenas uma cópia de `.env.test` e sem `ALLOW_PRIVATE_WEBHOOK_TARGETS` definido): iniciou (se `.env.test` fosse lido, a validação de produção recusaria a partida); readiness 200 com banco e Redis `up`; `RateLimit-Limit: 10` no login (e não 100000); registro 201 com token; `/v1/incidents` e `/v1/auth/me` 401 sem autenticação e `/me` 200 com token; `/metrics` 403 sem token e 200 com token; `/docs` 401 sem token e 200 com token; worker (`APP_ROLE=worker`) registrou início em JSON; nenhuma senha ou segredo nos logs. Encerramento gracioso por SIGTERM não foi testado aqui (Windows); é coberto pelo teste de shutdown em `queues.spec.ts`.

**Testes provados contra o código vulnerável** (proteção removida, teste falhou, arquivo restaurado e conferido): R3, S2 (logout, logout-all, reset × refresh), refresh × refresh, Q2, N1 (2 cenários), Q5b, W1, W2, W3, RL1, E1, TI1, T2 (2 cenários), B2, pinagem de DNS no SSRF, e escopo de tenant nas listagens. Corridas de idempotência e deduplicação de alertas usam concorrência real mas **não** a barreira determinística; a proteção nelas é o índice único do banco.

## 7. Riscos remanescentes

| Item | Classificação | Situação |
| --- | --- | --- |
| Rotação de chave de webhook | Resolvido | W1 |
| Duplicação de notificações | Mitigado | Durável via N1. Resta a janela entre o provedor aceitar a mensagem e o registro de enviado: reenvio após o lease de 2 min. Fechá-la exige chave de idempotência do provedor. |
| Rate limiter fail-open | Decisão de projeto | Documentado, medido (RL1), recuperação testada |
| Enumeração de contas por registro e convite | Risco aceito, mitigado | Limitado por IP e por usuário (E1); eliminação exige transporte de e-mail |
| Aviso de depreciação `pg` | Limitação operacional | Origem no Prisma 7.10; manter `pg` 8.x até correção do Prisma |
| Sem transporte real de e-mail/paging | Limitação operacional | O sistema não aciona ninguém de fato; transporte é injetável |
| Rotação de `JWT_REFRESH_SECRET` desloga todos | Decisão de projeto | Documentado |
| Imagem Docker e CI nunca executados | Requer trabalho | O job de CI com imagem + PostgreSQL + Redis existe, mas não foi executado; faz apenas smoke test, não roda a suíte de integração contra a imagem |

Nenhum achado de severidade alta ou crítica aberto conhecido.

## 8. Avaliação

Nota de prontidão para produção: **8/10**.

Sustentam a nota: todas as suítes (439 unitários, 152 de integração repetidos 4 vezes, 73 E2E) passaram contra PostgreSQL, Redis e BullMQ reais; as corridas de segurança são determinísticas e a maioria das correções tem teste comprovadamente falhando sem a proteção; o build de produção foi executado e validado.

Impedem nota maior: Docker e CI nunca foram executados, então a imagem entregue não tem evidência de funcionamento — e a inspeção do CI já encontrou um defeito (CI1) que teria feito o pipeline falhar sempre, o que mostra que um workflow nunca executado não é evidência; não há transporte real de notificações; e cada rodada anterior de revisão encontrou defeitos sérios que as anteriores declararam ausentes (incluindo um build que não iniciava), o que recomenda executar o pipeline de CI antes de confiar na nota.

## 9. Commits

Remediação anterior:

```
97e39f9 2b06c1b 0733f0d 1c926cd 55ad415 6d21ebe e70e5c9 69d04c3
27b145f 5a01056 dfa5d44 d41d951 4e20510 fed00ce 77f24a5 0dbdac9 bfcc90f
```

Passagem final:

```
cc87aa3 test: force the session race interleavings instead of hoping for them
07203ce fix: suppress duplicate notifications durably and test the escalation pipeline end to end
806c070 fix: support webhook key rotation and claim deliveries before sending them
9ee50a0 fix: make the rate limiter's fail-open mode observable and test outage recovery
37562a1 test: prove outbox atomicity and relay recovery after a crash mid-batch
5a70862 test: pin the second adversarial SSRF pass and the connection-level guarantees
031f1bf fix: refuse default database credentials and low-entropy secrets in production
a2649d9 test: cover alerts, current runbook versions and cross-tenant list filters
5c76702 fix: throttle account enumeration through registration and invitations
5fe0fe6 test: force the failed-job retry and duplicate escalation races with a row barrier
f3db620 fix: make the built application start, log as a worker, and ignore test config in production
55b7bfc test: pin which env files each mode reads, and match the metrics status in CI
eb0f761 docs: document the final hardening pass and correct the account enumeration claims
eaa2ab0 docs: bring the architecture failure table and idempotency notes up to date
```

Correções de F1–F7 (fase inicial): `7d00ee2`, `3ab3b94`, `96773df`, `7c0a67c`, `c40adeb`, `b0fed3e`.
