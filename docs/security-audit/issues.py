"""
Issues do GitHub prontas para copiar e colar, geradas a partir dos achados.

Achados com a mesma causa raiz sao agrupados numa unica issue (F2 e F3 compartilham a
opcionalidade de METRICS_TOKEN), para nao gerar ruido no rastreador.
"""

ISSUES = [
    {
        "title": "[Seguranca] /metrics e /docs ficam sem autenticacao em producao por padrao",
        "labels": "security, media",
        "findings": "F2, F3",
        "body": """## Descricao

Duas superficies ficam publicamente acessiveis em producao quando `METRICS_TOKEN` nao e
definido, que e o estado padrao:

1. **`GET /metrics`** — a rota e `@Public()` e a verificacao do token so ocorre dentro de
   `if (expected)`. Com `METRICS_TOKEN` vazio nao ha autenticacao alguma.
2. **`GET /docs` e `/docs/openapi.json`** — o middleware de autenticacao so e registrado
   quando `config.metricsToken` esta preenchido, e `SWAGGER_ENABLED` tem default `true`.

O bloco de validacao de producao em `env.validation.ts` verifica placeholders de segredo,
CORS, `LOG_PRETTY` e `ALLOW_PRIVATE_WEBHOOK_TARGETS`, mas **nao** verifica `METRICS_TOKEN`
nem `SWAGGER_ENABLED`. Um deploy que define apenas as variaveis marcadas como obrigatorias
no README sobe com as duas superficies abertas.

## Evidencia

`src/metrics/metrics.controller.ts:30-45`

```ts
@Public()
@Get('metrics')
@Header('Cache-Control', 'no-store')
async scrape(@Headers('authorization') authorization?: string): Promise<string> {
  if (!this.config.metricsEnabled) throw new NotFoundException();

  const expected = this.config.metricsToken;
  if (expected) {                       // <-- vazio => sem autenticacao
    const presented = authorization?.replace(/^Bearer\\s+/i, '') ?? '';
    if (!safeEqual(presented, expected)) throw new ForbiddenException();
  }

  return this.metrics.render();
}
```

`src/swagger.ts:48-52`

```ts
export function setupSwagger(app: INestApplication, config: AppConfigService): void {
  if (config.isProduction && config.metricsToken) {   // <-- guard condicionado ao token
    const token = config.metricsToken;
    app.use('/docs', (req, res, next) => { ... });
  }
```

`src/config/env.validation.ts:72-74` (defaults) e `:87-113` (bloco de producao, sem
verificacao de METRICS_TOKEN).

## Impacto

Divulgacao de informacao sem autenticacao. O corpo de `/metrics` contem a versao exata do
Node (`sentinelops_nodejs_version_info`), todos os templates de rota da API, contadores de
negocio agregados de todos os tenants e `sentinelops_auth_failures_total`, que revela a um
atacante a eficacia de um ataque de forca bruta em andamento. `/docs` publica o mapa
completo da superficie de ataque.

## Correcao sugerida

No `superRefine` de `src/config/env.validation.ts`, quando `NODE_ENV=production`:

- exigir `METRICS_TOKEN` se `METRICS_ENABLED` for verdadeiro;
- exigir `SWAGGER_ENABLED=false`, ou proteger `/docs` com uma variavel propria
  (`DOCS_TOKEN`) em vez de reutilizar o token de metricas.

O processo deve falhar no boot, no mesmo padrao ja usado para os placeholders de segredo.

## Criterios de aceite

- [ ] Subir com `NODE_ENV=production` e `METRICS_ENABLED=true` sem `METRICS_TOKEN` falha no boot com mensagem clara
- [ ] Subir com `NODE_ENV=production` e `SWAGGER_ENABLED=true` sem token de docs falha no boot
- [ ] `GET /metrics` sem credencial retorna 403 quando o token esta configurado
- [ ] `GET /docs` sem credencial retorna 401 em producao
- [ ] Teste de regressao cobre o boot recusado (espelhando o job `docker` do CI que ja testa placeholders)
- [ ] `.env.example` e o README deixam de apresentar `METRICS_TOKEN` como opcional
- [ ] Testes existentes de validacao de ambiente continuam passando
""",
    },
    {
        "title": "[Seguranca] Rotulo de metrica 'source' aceita valor livre e permite explosao de cardinalidade",
        "labels": "security, media",
        "findings": "F7",
        "body": """## Descricao

O campo `source` de `POST /v1/alerts` e uma string livre de ate 64 caracteres, sem
restricao de conteudo nem lista permitida, e e usado diretamente como **rotulo** do
contador Prometheus `sentinelops_alerts_ingested_total`.

Cada valor distinto cria uma serie temporal nova no registro do `prom-client`, mantida em
memoria pelo tempo de vida do processo. Um cliente autenticado pode gerar series ilimitadas
enviando um `source` diferente a cada alerta.

O proprio codigo documenta a invariante contraria em `src/metrics/metrics.service.ts:9`
("every label here has a small, bounded set of values"), o que confirma que a exposicao nao
e intencional.

## Evidencia

`src/alerts/dto/alert.dto.ts` — campo `source`, sem restricao de caracteres:

```ts
@IsString()
@MinLength(1)
@MaxLength(64)
source!: string;
```

`src/alerts/alerts.service.ts:77, 102, 133, 153` — chega ao rotulo sem normalizacao:

```ts
this.metrics.alertsIngested.inc({ source: dto.source, outcome: 'created' });
```

## Impacto

Degradacao de disponibilidade para **todos** os tenants do deployment, nao apenas para o
originador: crescimento ilimitado de memoria no processo da API — que roda com
`--max-old-space-size=384` na imagem de producao, tornando o OOM mais provavel — e aumento
progressivo do tempo de scrape ate a falha da coleta de metricas.

O limitador de ingestao (600/min por chave, padrao) restringe o ritmo, mas nao o total
acumulado ao longo de horas.

## Correcao sugerida

Mapear `source` para um conjunto fechado no ponto de uso, mantendo o valor original apenas
na coluna do banco:

```ts
const KNOWN_SOURCES = new Set(['prometheus', 'datadog', 'grafana', 'cloudwatch', 'sentry']);
const sourceLabel = KNOWN_SOURCES.has(dto.source) ? dto.source : 'other';
this.metrics.alertsIngested.inc({ source: sourceLabel, outcome: 'created' });
```

Opcionalmente, restringir tambem o DTO com `@Matches(/^[a-z0-9-]{1,32}$/)`.

## Criterios de aceite

- [ ] O rotulo `source` so assume valores de um conjunto fechado conhecido
- [ ] Valores desconhecidos sao colapsados num unico rotulo (`other`)
- [ ] O valor original continua sendo persistido em `alerts.source`, sem perda de dado
- [ ] Teste de regressao ingere alertas com N sources distintos e verifica que o numero de series nao cresce com N
- [ ] O comentario de disciplina de rotulos em `metrics.service.ts` passa a ser verdadeiro
- [ ] Testes de deduplicacao de alertas continuam passando
""",
    },
    {
        "title": "[Seguranca] /metrics responde como text/html e injeta HTML nao escapado de rotulo controlado pelo usuario",
        "labels": "security, low",
        "findings": "F6",
        "body": """## Descricao

O handler de `/metrics` retorna uma string e nao define `Content-Type`. O Express aplica
entao seu padrao, `text/html; charset=utf-8` — **medido empiricamente durante a
auditoria**, nao inferido.

O rotulo `source` vem do corpo de `POST /v1/alerts` e o `prom-client` escapa apenas barra
invertida, quebra de linha e aspas duplas. Os caracteres `<` e `>` passam intactos, de modo
que marcacao HTML injetada e servida dentro de uma resposta declarada como HTML.

Medicao real obtida na auditoria:

```
Content-Type: text/html; charset=utf-8
sentinelops_alerts_ingested_total{source="\\"> <script>alert(1)</script> <x y=\\"",outcome="created"} 1
```

O `MetricsService` **ja expoe o Content-Type correto** e ele nunca foi ligado ao handler.

## Evidencia

`src/metrics/metrics.controller.ts:32-45` — define apenas `Cache-Control`:

```ts
@Header('Cache-Control', 'no-store')
async scrape(...): Promise<string> {
  ...
  return this.metrics.render();
}
```

`src/metrics/metrics.service.ts:155-157` — getter correto, nunca usado:

```ts
get contentType(): string {
  return this.registry.contentType;
}
```

## Impacto

Injecao de HTML na pagina que o operador consulta, permitindo falsificacao de conteudo e
links de phishing. A execucao de JavaScript inline **esta mitigada** pelo CSP efetivo do
helmet (`script-src 'self'`, `script-src-attr 'none'`), verificado na mesma medicao — por
isso a severidade e baixa e nao alta. Um deployment que enfraqueca o CSP, ou uma ferramenta
que renderize o conteudo sem CSP, elevaria o impacto a XSS armazenado.

Pre-condicao: uma chave de API com escopo `alerts:ingest` em qualquer organizacao.

## Correcao sugerida

Declarar o Content-Type correto da exposicao Prometheus, usando o getter existente:

```ts
@Header('Content-Type', 'text/plain; version=0.0.4; charset=utf-8')
```

Isso encerra a classe inteira, porque o navegador deixa de interpretar o corpo como HTML.
Vale combinar com a issue de cardinalidade, que restringe o valor do rotulo na origem.

## Criterios de aceite

- [ ] `GET /metrics` responde com `Content-Type: text/plain; version=0.0.4`
- [ ] Um rotulo contendo `<script>` nao e mais servido dentro de uma resposta HTML
- [ ] O scrape do Prometheus continua funcionando (formato de exposicao inalterado)
- [ ] Teste de regressao afirma o Content-Type do endpoint
- [ ] Testes existentes de metricas continuam passando
""",
    },
    {
        "title": "[Seguranca] Protecao do seed depende de NODE_ENV e nao do banco alvo; credenciais de demo sao publicas",
        "labels": "security, media",
        "findings": "F5",
        "body": """## Descricao

O seed de demonstracao aborta apenas quando `NODE_ENV === 'production'`. A verificacao
observa uma variavel de shell ambiente e nao o alvo real da operacao, que e
`DATABASE_URL`.

`NODE_ENV` normalmente esta definido **dentro do container**, nao no shell do operador.
Executar `npm run db:seed` numa maquina de manutencao com `DATABASE_URL` apontando para
producao passa pela verificacao.

Quando isso acontece, o seed:

- executa `deleteMany` na organizacao `acme-engineering` (destrutivo, se existir);
- cria cinco usuarios — incluindo um `OWNER` — com a senha `sentinelops-demo-2026`,
  publicada no repositorio;
- cria uma chave de API cujo valor em texto claro esta no codigo-fonte, sem expiracao, com
  escopos `alerts:ingest` e `services:read`.

## Evidencia

`prisma/seed.ts:32`

```ts
const DEMO_PASSWORD = 'sentinelops-demo-2026';
```

`prisma/seed.ts:43-45`

```ts
if (process.env.NODE_ENV === 'production') {
  throw new Error('Refusing to seed demo data into a production database');
}
```

`prisma/seed.ts:717-727`

```ts
const demoApiKey = 'so_5e6564656d6f_sentinelops-demo-ingestion-key-0001';
await prisma.apiKey.create({
  data: {
    prefix: 'so_5e6564656d6f',
    keyHash: createHash('sha256').update(demoApiKey, 'utf8').digest('hex'),
    scopes: ['alerts:ingest', 'services:read'],
    ...
  },
});
```

## Impacto

Credenciais funcionais de valor publicamente conhecido plantadas num banco real: cinco
contas, uma delas `OWNER`, e uma chave de API valida. Qualquer pessoa que tenha lido o
repositorio obtem acesso imediato.

Nao e acionavel por um atacante externo — depende de erro de operacao — mas a consequencia
e severa o bastante para justificar a correcao.

## Correcao sugerida

Condicionar a protecao ao alvo, nao ao ambiente:

- abortar se `DATABASE_URL` nao apontar para `localhost` / `127.0.0.1`, exigindo
  confirmacao explicita (`SEED_CONFIRM=yes`) para qualquer outro host;
- gerar a chave de API de demonstracao aleatoriamente a cada execucao e imprimi-la no
  console, em vez de fixa-la no codigo;
- manter a senha de demo fixa (ela precisa estar documentada), mas apenas sob a protecao
  acima.

## Criterios de aceite

- [ ] O seed aborta quando `DATABASE_URL` aponta para host remoto sem confirmacao explicita
- [ ] O seed continua funcionando sem atrito no fluxo local documentado no README
- [ ] A chave de API de demonstracao passa a ser aleatoria por execucao
- [ ] Nenhum valor de chave de API em texto claro permanece no codigo-fonte
- [ ] O README reflete o novo procedimento
""",
    },
    {
        "title": "[Seguranca] docker-compose.yml fixa segredos e NODE_ENV=development, anulando as protecoes de producao",
        "labels": "security, media",
        "findings": "F4",
        "body": """## Descricao

O `docker-compose.yml` define segredos de assinatura JWT diretamente no arquivo e, ao mesmo
tempo, define `NODE_ENV: development`.

Os valores nao sao segredos reais — sao placeholders, e `env.validation.ts:96-100` os
rejeita explicitamente. O problema e que essa rejeicao esta condicionada a
`NODE_ENV === 'production'` (linha 88). O compose desarma exatamente o mecanismo que
existe para protege-lo.

Quem subir este compose num servidor obtem simultaneamente:

- chaves de assinatura JWT de conhecimento publico;
- `CORS_ORIGINS: '*'`;
- `ALLOW_PRIVATE_WEBHOOK_TARGETS: 'true'` (protecao SSRF desligada);
- senha do PostgreSQL `sentinelops`;
- `/metrics` e `/docs` publicos, por `METRICS_TOKEN` ausente.

## Evidencia

`docker-compose.yml:74, 81-83, 89` (servico `api`) e `:107, 111-113, 116` (servico `worker`):

```yaml
api:
  environment:
    NODE_ENV: development
    JWT_SECRET: dev-only-access-token-secret-change-me-0123456789
    JWT_REFRESH_SECRET: dev-only-refresh-token-secret-change-me-0123456789
    WEBHOOK_SIGNING_SECRET: dev-only-webhook-signing-secret-change-me-0123456789
    CORS_ORIGINS: '*'
    ALLOW_PRIVATE_WEBHOOK_TARGETS: 'true'
```

`docker-compose.yml:14` — `POSTGRES_PASSWORD: sentinelops`.

## Impacto

Se o arquivo for usado fora da maquina do desenvolvedor: comprometimento total da
autenticacao. Com `JWT_SECRET` conhecido, qualquer pessoa assina um access token valido
para qualquer usuario de qualquer organizacao, contornando integralmente o isolamento de
tenant que o restante do sistema implementa com cuidado.

Mitigacao existente: o cabecalho do arquivo diz "Local development stack" e a secao
Deployment do README orienta corretamente a construir a imagem e injetar variaveis reais.

## Correcao sugerida

Externalizar os segredos usando a sintaxe de erro obrigatorio do compose, que transforma a
ausencia em falha imediata em vez de silenciosamente usar um padrao inseguro:

```yaml
JWT_SECRET: ${JWT_SECRET:?defina JWT_SECRET no seu .env local}
```

Acrescentar no topo do arquivo um aviso explicito de que ele nao deve ser usado fora da
maquina do desenvolvedor, e apontar para a secao Deployment do README.

## Criterios de aceite

- [ ] Nenhum valor de segredo permanece embutido no `docker-compose.yml`
- [ ] `docker compose up` sem as variaveis definidas falha com mensagem clara
- [ ] O fluxo local documentado no README continua funcionando com `cp .env.example .env`
- [ ] O arquivo declara no topo que e exclusivo de desenvolvimento
- [ ] O README nao sugere o compose como caminho de producao
""",
    },
    {
        "title": "[Seguranca] Logout revoga familia de sessoes sem verificar posse do refresh token",
        "labels": "security, low",
        "findings": "F8",
        "body": """## Descricao

`AuthService.logout` extrai a claim `fam` do refresh token apresentado e revoga toda a
familia de sessoes correspondente, **sem comparar a claim `sub` com o usuario
autenticado**. `SessionService.revokeFamily` filtra apenas por `family`, sem `userId`.

Um usuario autenticado que possua um refresh token valido de outra pessoa consegue encerrar
todas as sessoes daquele dispositivo da vitima.

Alem disso, a linha de auditoria e gravada na organizacao **do chamador**, tendo o chamador
como ator, enquanto as sessoes revogadas pertencem a outro usuario — a trilha atribui a
acao ao tenant errado.

## Evidencia

`src/auth/auth.service.ts:220-238`

```ts
async logout(refreshToken: string, organizationId: string, userId: string): Promise<void> {
  let family: string;
  try {
    family = this.tokens.verifyRefreshToken(refreshToken).fam;   // claims.sub ignorado
  } catch { return; }

  await this.sessions.revokeFamily(family, 'user_logout');       // sem filtro por usuario
  await this.audit.record({ organizationId, ..., actor: { type: ActorType.USER, id: userId } });
}
```

`src/auth/session.service.ts:148-153`

```ts
async revokeFamily(family: string, reason: string): Promise<void> {
  await this.prisma.session.updateMany({
    where: { family, revokedAt: null },        // <-- sem userId
    data: { revokedAt: new Date(), revokedReason: reason },
  });
}
```

`RefreshTokenClaims` em `src/auth/token.service.ts` ja declara `sub`, portanto a informacao
necessaria esta disponivel e apenas nao e usada.

## Impacto

Negacao de servico direcionada sobre as sessoes da vitima, e registro de auditoria
atribuido incorretamente a outra organizacao, prejudicando investigacoes.

Nao e escalacao de privilegio: quem ja possui o refresh token da vitima pode renovar as
sessoes dela diretamente. Trata-se de uma verificacao de posse ausente — defesa em
profundidade — e de um erro de atribuicao na trilha.

## Correcao sugerida

```ts
const claims = this.tokens.verifyRefreshToken(refreshToken);
if (claims.sub !== userId) return;                      // token de outra pessoa: sem efeito
await this.sessions.revokeFamily(family, userId, 'user_logout');
```

E incluir `userId` na clausula `where` do `updateMany` em `revokeFamily`.

## Criterios de aceite

- [ ] `logout` com refresh token de outro usuario nao revoga sessao alguma
- [ ] `revokeFamily` inclui `userId` no predicado da consulta
- [ ] O logout legitimo continua funcionando e permanece idempotente
- [ ] A trilha de auditoria so registra logout para o usuario autenticado
- [ ] Teste de regressao cobre o caso de token de terceiro
- [ ] Os testes existentes de sessao e rotacao continuam passando
""",
    },
    {
        "title": "[Seguranca] GET /v1/jobs/queues nao e escopado por organizacao",
        "labels": "security, low",
        "findings": "F1",
        "body": """## Descricao

`GET /v1/jobs/queues` e o unico handler de dominio que nao recebe `@CurrentOrg()` e nao
repassa `organizationId` a nenhuma consulta. Ele retorna contadores globais do BullMQ, que
agregam os jobs de todas as organizacoes do deployment.

O handler vizinho `GET /v1/jobs/failed` (linhas 57-74) e corretamente escopado e delega a
`DeadLetterService.list`, onde `organizationId` entra no `WHERE` — o que evidencia que a
omissao aqui e acidental e nao um padrao do modulo.

## Evidencia

`src/jobs/jobs.controller.ts:128-145`

```ts
@Get('queues')
@RequirePermissions(Permission.JobRead)
async queueDepth() {                       // <-- sem @CurrentOrg()
  await this.queues.refreshDepthMetrics();
  return Promise.all(
    ALL_QUEUES.map(async (name) => ({
      queue: name,
      counts: await this.queues
        .queue(name)
        .getJobCounts('waiting', 'active', 'delayed', 'failed'),
    })),
  );
}
```

Contraste com `src/jobs/dead-letter.service.ts:114-121`, onde o filtro existe:

```ts
const where: Prisma.FailedJobWhereInput = {
  organizationId: query.organizationId,
  ...
};
```

## Impacto

Divulgacao cruzada de informacao agregada: um cliente consegue inferir o volume operacional
dos demais clientes da plataforma — escalonamentos pendentes, entregas de webhook em fila,
jobs falhados. Nao expoe registros, identificadores nem dados pessoais de outro tenant, o
que mantem a severidade baixa.

Pre-condicao: autenticacao com permissao `job:read`, ou seja, papel `ADMIN` ou `OWNER` de
qualquer organizacao.

## Correcao sugerida

Preferencialmente, remover o endpoint da API voltada ao cliente e manter a informacao
apenas em `/metrics`, que e a superficie do operador — o proprio docstring do handler diz
que sao "os mesmos numeros expostos como `sentinelops_queue_depth`".

Se o dado precisar continuar disponivel ao tenant, derivar os contadores de uma consulta ao
PostgreSQL filtrada por `organization_id`, em vez dos contadores globais do BullMQ.

## Criterios de aceite

- [ ] O endpoint deixa de expor contadores globais a usuarios de um tenant
- [ ] Se mantido, retorna apenas numeros derivados da organizacao do chamador
- [ ] Teste de isolamento verifica que dois tenants nao observam os numeros um do outro
- [ ] `/metrics` continua expondo a visao global para o operador
- [ ] Os testes existentes de DLQ continuam passando
""",
    },
]
