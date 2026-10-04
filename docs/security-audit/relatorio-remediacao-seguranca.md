# SentinelOps — Relatório de remediação e revalidação de segurança

**Data:** 15/09/2026 · **Base:** auditoria original na revisão `5c3a36e` (`relatorio-auditoria-seguranca.pdf`, mantido sem alterações como registro histórico) · **Revisão validada:** a ponta do branch `main` após os commits listados na seção 8.

Este relatório substitui a leitura do relatório original apenas no que diz respeito ao estado atual. O original continua correto sobre o que foi observado naquela revisão e não foi reescrito.

## 1. Resumo

A auditoria original encontrou 8 achados (F1–F8) e declarou vários mecanismos como "revisados e sólidos" **sem executar as suítes de integração e ponta a ponta**, que exigem PostgreSQL e Redis reais. Esta segunda passagem corrigiu F1–F8 e executou todas as suítes contra PostgreSQL 16.14 e Redis 7.4.11 reais. Essa execução encontrou defeitos que a primeira passagem não tinha como ver, alguns em áreas que ela havia marcado como sólidas:

- **Um SSRF de severidade alta (F9)**: o parser de URL normaliza `[::ffff:127.0.0.1]` para `[::ffff:7f00:1]` antes da validação, e a validação só reconhecia a grafia com pontos.
- **Toda a camada de filas estava quebrada em produção**: o BullMQ rejeita IDs de job com `:` fora do formato de três partes, e os IDs de escalonamento, notificação e entrega de webhook tinham duas ou quatro partes. Nenhum escalonamento era agendado e criar um incidente com política de escalonamento respondia 500.
- Vários defeitos de concorrência e confiabilidade, descritos na seção 3.

Todos os defeitos listados foram corrigidos e cobertos por testes. Para quatro deles foi **verificado, revertendo a correção e executando o teste, que o teste de fato falha no código antigo** (seção 5); para os demais essa verificação não foi feita.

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
| Q5 | Escalonamento avançava o nível antes de gravar os efeitos; uma nova tentativa após falha parcial se achava duplicata e ninguém era acionado | Avanço, timeline e outbox na mesma transação; retomada idempotente | `queues.spec.ts` cobre o job duplicado; **o caminho de retomada após falha parcial não tem teste direto** |
| Q6 | Falha ao agendar escalonamento após o commit respondia 500; o cliente repetia com a mesma Idempotency-Key e criava incidente duplicado | Falha registrada e medida; varredura reagenda escalonamentos perdidos | `test/integration/redis-outage.spec.ts` |
| Q7 | Com Redis inacessível, `enqueue` e o shutdown ficavam pendurados indefinidamente (fila offline com tentativas ilimitadas) | Conexões de produtor com falha rápida, espera de prontidão limitada e timeouts | `redis-outage.spec.ts` (Redis que aceita TCP e nunca responde) |
| Q8 | Retry de job falho verificava e depois atualizava: retries concorrentes enfileiravam cópias | Atualização condicional antes de enfileirar, revertida se o enfileiramento falhar | `test/integration/failed-jobs.spec.ts` |
| D1 | 12 avisos de severidade alta no `npm audit` (multer, deepmerge-ts, mysql2, transitivos) | `overrides` para versões corrigidas; remoção de `@nestjs/bullmq` e `@nestjs/terminus`, nunca importados | `npm audit --audit-level=high`: 0 vulnerabilidades |

Menores: SNI não é enviado para URL com IP literal (RFC 6066); logs do Prisma passam pelo logger estruturado em vez de linhas soltas no stdout; CI passou a rodar `prisma validate` e a falhar em drift entre `schema.prisma` e as migrations (verificado introduzindo drift: saída 2).

## 4. Isolamento entre tenants (segunda passagem)

Revisados: incidentes, alertas, runbooks e versões, postmortems, webhooks e entregas, API keys, audit logs, políticas de escalonamento, jobs falhos, chaves de idempotência, usuários, memberships e convites, e o contexto de tenant em jobs, webhooks e outbox. Todas as leituras e escritas por ID levam `organizationId` no `WHERE` ou são precedidas por uma leitura escopada; IDs referenciados em corpos de requisição são verificados. Os problemas encontrados foram S3, S4 e Q4 acima.

Testes executados: `test/e2e/tenant-isolation.spec.ts` (leituras, escritas, referências cruzadas, listagens, credenciais de máquina), `test/integration/failed-jobs.spec.ts` (DLQ e audit log entre tenants, jobs de plataforma nunca expostos), `test/integration/memberships.spec.ts` e o teste de escopo de chaves de idempotência em `test/integration/idempotency.spec.ts`.

## 5. Validação — o que foi EXECUTADO

Ambiente: Windows 10, Node 24.20.0, PostgreSQL 16.14 e Redis 7.4.11 reais, executados localmente a partir de binários portáteis (Docker não está instalado nesta máquina). Banco de teste recriado do zero e migrations aplicadas antes da execução final.

| Verificação | Resultado |
| --- | --- |
| `prisma validate`, `prisma migrate deploy` (banco vazio), drift check | Executado · aprovado |
| `npm run lint`, `format:check`, `typecheck`, `build`, `openapi:export` | Executado · aprovado |
| Unitários com limites de cobertura (`test:cov`) | Executado · 403/403 · 16 suítes · limites atendidos |
| Integração, PostgreSQL e Redis reais (`test:integration`) | Executado · 134/134 · 10 suítes · repetido uma segunda vez: 134/134 |
| Ponta a ponta (`test:e2e`) | Executado · 65/65 · 3 suítes |
| `npm audit --audit-level=high` | Executado · 0 vulnerabilidades |
| Testes provam o defeito (correção revertida temporariamente) | Executado para R3 (3 falhas, `Invalid IP address: undefined`), S2 (falhou em 3 de 3 execuções), Q2 (entrega saudável não ocorreu em 8 s); Q1 comprovado com `Queue.add` real para cada formato de ID |
| Imagem Docker e `docker compose` | **Não executado** — Docker indisponível; Dockerfile apenas revisado |
| GitHub Actions | **Não executado** — nenhum workflow foi disparado nesta revisão |

Observações honestas sobre os testes:
- O teste de corrida "reset de senha × refresh" também passou com o lock removido; é evidência fraca para S2. O teste "logout × refresh" é o que comprova a correção.
- Os testes de fila e de corrida dependem de tempo real (backoff de 2 s, janelas de concorrência). Passaram em todas as execuções feitas, mas não houve campanha sistemática contra intermitência.
- A maior parte das suítes de integração substitui o produtor de filas por um gravador; o caminho real do BullMQ é coberto por `queues.spec.ts` e `redis-outage.spec.ts`.

## 6. Riscos remanescentes

- **Chave de cifragem dos segredos de webhook derivada de `WEBHOOK_SIGNING_SECRET`**: trocar a variável torna os segredos existentes indecifráveis; não há migração de re-cifragem.
- **Supressão de notificação duplicada depende da retenção de jobs concluídos pelo BullMQ** (até 1 h ou 1.000 jobs). Um job de escalonamento duplicado que chegue depois disso pode acionar duas vezes.
- **O rate limiter falha aberto** quando o Redis está fora (decisão documentada, medida e registrada em log).
- **Enumeração de contas**: o registro responde 409 para e-mail existente, e o convite distingue conta nova de conta existente pela forma da resposta. Aceito, mas não eliminado.
- **Sessões anteriores à migration** sem organização são fixadas no próximo refresh apenas se o usuário tiver uma única membership; as demais exigem novo login.
- **Aviso de depreciação do `pg`** ("client.query() when the client is already executing a query") originado no interpretador de consultas do Prisma dentro de transações; não afeta a correção hoje, mas vira erro no `pg@9`.
- **Sem transporte real de e-mail/paging**; o worker de notificação registra em log.
- **Imagem Docker e CI não executados nesta revisão** (seção 5).

## 7. Avaliação

O projeto está substancialmente mais correto e defensável do que na auditoria original, e agora há evidência executada em infraestrutura real em vez de suposição. Mas o resultado mais importante desta revisão é o contrário de uma nota alta: um sistema cujo propósito é acionar pessoas não agendava nenhum escalonamento, e a suíte de testes passava assim mesmo, porque a fila era simulada. Os defeitos encontrados só apareceram quando os testes rodaram contra PostgreSQL e Redis reais.

Não é apropriado chamar o projeto de "10/10". É um backend de portfólio sólido, com as limitações da seção 6, cuja qualidade agora está sustentada por testes que exercitam a infraestrutura real. Os próximos passos com maior retorno são executar o pipeline de CI e a imagem Docker, e manter os testes com filas reais como parte obrigatória do CI.

## 8. Commits desta revisão

```
97e39f9 fix: connect Redis at startup and close resources in the right shutdown phase
2b06c1b fix: classify IPv6 targets numerically to close an SSRF bypass
0733f0d fix: make pinned webhook delivery work on Node 24 and bound it with a deadline
1c926cd fix: verify refresh-token ownership on logout and bind access tokens to sessions
55ad415 test: register the isolation fixture webhook on loopback instead of an unresolvable host
6d21ebe fix: require consent to join an organization and keep sessions in their organization
e70e5c9 fix: claim a failed job before re-enqueueing it
69d04c3 fix: make escalation and webhook jobs actually enqueue, and make them reliable
27b145f fix: fail fast instead of hanging when Redis is unreachable
5a01056 test: concurrent incident writers and concurrent outbox relays against real infrastructure
dfa5d44 ci: validate the Prisma schema and fail on schema drift from migrations
d41d951 fix: do not send an IP address as the TLS server name
4e20510 docs: document the remediation fixes, invitations, session binding and outage behaviour
fed00ce test: cover the IPv6 parser's refusal paths directly
77f24a5 test: reach the relay's protected process() without a cast lint strips
0dbdac9 build: remove unused Nest packages and pin patched transitive dependencies
```

Correções de F1–F7 (fase anterior): `7d00ee2`, `3ab3b94`, `96773df`, `7c0a67c`, `c40adeb`, `b0fed3e`.
