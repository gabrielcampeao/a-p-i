"""
Conteudo da auditoria de seguranca do SentinelOps.

Separado do gerador para que o relatorio possa ser regenerado depois de corrigir um
achado, editando apenas este arquivo. Cada achado referencia arquivo e linha reais,
verificados no codigo em 2026-09-15.
"""

PROJECT = "SentinelOps"
AUDIT_DATE = "15 de setembro de 2026"
COMMIT = "5c3a36e"

SEVERITY_COLORS = {
    "Critica": "#B91C1C",
    "Alta": "#EA580C",
    "Media": "#D97706",
    "Baixa": "#2563EB",
    "Forca": "#059669",
}

STACK = [
    ("Linguagem", "TypeScript 5.9 em modo strict (noUncheckedIndexedAccess, noImplicitAny)"),
    ("Runtime", "Node.js 24 LTS"),
    ("Framework", "NestJS 11 sobre Express 5 (platform-express)"),
    ("ORM", "Prisma 7 com driver adapter @prisma/adapter-pg sobre PostgreSQL 16"),
    ("Autenticacao", "JWT HS256 proprio (@nestjs/jwt) + Argon2id (@node-rs/argon2) + chaves de API com hash SHA-256"),
    ("Autorizacao", "Matriz de permissoes com guards globais (AuthenticationGuard, RateLimitGuard, PermissionsGuard)"),
    ("Filas", "BullMQ 5 sobre Redis 7 (ioredis)"),
    ("Validacao", "class-validator nos DTOs de entrada; Zod para variaveis de ambiente"),
    ("Frontend", "NENHUM - projeto exclusivamente backend (API JSON)"),
    ("Templates HTML", "NENHUM - sem ejs, pug, handlebars ou serve-static"),
    ("Infraestrutura", "Dockerfile multi-stage, docker-compose.yml, GitHub Actions (.github/workflows/ci.yml)"),
]

METHODOLOGY = [
    (
        "1. Isolamento de banco / tenant",
        "O projeto nao usa Supabase nem RLS do PostgreSQL. O isolamento e feito na camada de "
        "servico: todo metodo recebe organizationId e o inclui na clausula WHERE, e o "
        "organizationId vem sempre do principal autenticado via @CurrentOrg(). A auditoria "
        "enumerou as 165 chamadas Prisma do diretorio src/ e classificou cada uma quanto ao "
        "escopo de tenant.",
    ),
    (
        "2. Privilegios apenas no navegador",
        "Categoria NAO APLICAVEL na forma literal: o repositorio nao contem frontend nem "
        "motor de templates. O equivalente no stack detectado - verificar se toda rota "
        "privilegiada exige permissao no servidor - foi auditado mesmo assim, enumerando as "
        "78 operacoes HTTP e conferindo o decorator @RequirePermissions em cada uma.",
    ),
    (
        "3. IDOR / autorizacao em nivel de objeto",
        "Foram inspecionados todos os 12 controllers, as 78 operacoes e os 46 parametros de "
        "rota, seguindo cada identificador ate a consulta Prisma correspondente para "
        "confirmar se o filtro de tenant e aplicado na propria query.",
    ),
    (
        "4. Segredos expostos / embutidos",
        "Varredura da arvore de trabalho e de todo o historico Git (9 commits, 356 objetos) "
        "com padroes de credenciais reais, alem da revisao manual de .env.example, .env.test, "
        "docker-compose.yml, Dockerfile, workflow de CI e seed. A analise distingue "
        "placeholder publico intencional de segredo real, e verifica se a validacao de "
        "producao rejeita valores inseguros.",
    ),
    (
        "5. Entrada nao sanitizada / XSS",
        "Sem frontend, a analise concentrou-se nos sinks do backend: respostas que o "
        "navegador renderiza, Content-Type efetivo de cada endpoint, SQL bruto e execucao "
        "dinamica de codigo. O Content-Type real de /metrics foi medido empiricamente com "
        "uma sonda temporaria, nao inferido.",
    ),
]

SCOPE = (
    "Todo o repositorio na revisao {commit}: 110 arquivos TypeScript em src/ (~12.041 linhas), "
    "22 arquivos de teste (~4.781 linhas), 2 migracoes SQL, o schema Prisma, os arquivos de "
    "infraestrutura (Dockerfile, docker-compose.yml, GitHub Actions) e todo o historico Git."
).format(commit=COMMIT)

# ---------------------------------------------------------------------------
# Achados
# ---------------------------------------------------------------------------

FINDINGS = [
    {
        "id": "F1",
        "category": "1. Isolamento de tenant",
        "severity": "Baixa",
        "title": "Endpoint de agregacao GET /v1/jobs/queues nao e escopado por organizacao",
        "file": "src/jobs/jobs.controller.ts",
        "lines": "128-145",
        "snippet": """@Get('queues')
@RequirePermissions(Permission.JobRead)
async queueDepth() {
  await this.queues.refreshDepthMetrics();
  return Promise.all(
    ALL_QUEUES.map(async (name) => ({
      queue: name,
      counts: await this.queues
        .queue(name)
        .getJobCounts('waiting', 'active', 'delayed', 'failed'),
    })),
  );
}""",
        "why": (
            "O handler e o unico de todo o dominio que nao recebe @CurrentOrg() e nao repassa "
            "organizationId a nenhuma consulta. Ele le contadores globais do BullMQ, que "
            "agregam os jobs de todas as organizacoes do deployment. Compare com o handler "
            "vizinho GET /v1/jobs/failed (linhas 57-74), que e corretamente escopado e delega "
            "a DeadLetterService.list, onde organizationId entra no WHERE."
        ),
        "conditions": (
            "Requer autenticacao como usuario com a permissao job:read, ou seja, papel ADMIN "
            "ou OWNER de qualquer organizacao. Nao e exploravel anonimamente."
        ),
        "impact": (
            "Divulgacao cruzada de informacao agregada: um cliente consegue inferir o volume "
            "operacional dos demais clientes da plataforma (quantidade de escalonamentos "
            "pendentes, entregas de webhook em fila, jobs falhados). Nao expoe registros, "
            "identificadores nem dados pessoais de outro tenant, o que limita a severidade."
        ),
        "fix": (
            "Remover o endpoint da API voltada ao cliente e manter a informacao apenas em "
            "/metrics, que e a superficie do operador; ou, se o dado precisar continuar "
            "disponivel ao tenant, derivar os contadores de uma consulta ao PostgreSQL "
            "filtrada por organization_id em vez dos contadores globais do BullMQ."
        ),
    },
    {
        "id": "F2",
        "category": "4. Segredos e padroes inseguros",
        "severity": "Media",
        "title": "/metrics fica sem autenticacao em producao por padrao (METRICS_TOKEN opcional)",
        "file": "src/metrics/metrics.controller.ts",
        "lines": "30-45 (e src/config/env.validation.ts:87-113)",
        "snippet": """@Public()
@Get('metrics')
@Header('Cache-Control', 'no-store')
async scrape(@Headers('authorization') authorization?: string): Promise<string> {
  if (!this.config.metricsEnabled) throw new NotFoundException();

  const expected = this.config.metricsToken;
  if (expected) {                       // <-- se vazio, nenhuma autenticacao
    const presented = authorization?.replace(/^Bearer\\s+/i, '') ?? '';
    if (!safeEqual(presented, expected)) throw new ForbiddenException();
  }

  return this.metrics.render();
}""",
        "why": (
            "A rota e @Public() e a verificacao do token so acontece dentro de if (expected). "
            "METRICS_TOKEN e declarado como z.string().optional() em env.validation.ts:73 e "
            "METRICS_ENABLED tem default true (linha 72). O bloco de validacao de producao "
            "(env.validation.ts:87-113) verifica placeholders de segredo, CORS, LOG_PRETTY e "
            "ALLOW_PRIVATE_WEBHOOK_TARGETS, mas nao verifica METRICS_TOKEN. Logo, um deploy "
            "que define apenas as variaveis listadas como obrigatorias no README sobe com "
            "/metrics totalmente publico. O .env.example entrega METRICS_TOKEN= vazio."
        ),
        "conditions": (
            "Producao, com METRICS_TOKEN ausente ou vazio (o padrao) e a porta da aplicacao "
            "acessivel ao atacante. Nao requer autenticacao alguma."
        ),
        "impact": (
            "Divulgacao de informacao sem autenticacao. O corpo inclui a versao exata do Node "
            "(sentinelops_nodejs_version_info), todos os templates de rota da API, contadores "
            "de negocio agregados de todos os tenants (incidentes ativos por severidade, "
            "alertas ingeridos, escalonamentos) e sentinelops_auth_failures_total, que revela "
            "a eficacia de um ataque de forca bruta em andamento."
        ),
        "fix": (
            "Exigir METRICS_TOKEN quando NODE_ENV=production e METRICS_ENABLED=true, no "
            "superRefine de env.validation.ts, fazendo o processo falhar no boot. "
            "Alternativamente, expor /metrics apenas em uma porta interna separada."
        ),
    },
    {
        "id": "F3",
        "category": "4. Segredos e padroes inseguros",
        "severity": "Baixa",
        "title": "Documentacao OpenAPI publica em producao quando METRICS_TOKEN nao esta definido",
        "file": "src/swagger.ts",
        "lines": "48-61",
        "snippet": """export function setupSwagger(app: INestApplication, config: AppConfigService): void {
  if (config.isProduction && config.metricsToken) {   // <-- guard so existe com token
    const token = config.metricsToken;
    app.use('/docs', (req, res, next) => { ... });
  }

  const document = SwaggerModule.createDocument(app, buildOpenApiConfig());
  SwaggerModule.setup('docs', app, document, { jsonDocumentUrl: 'docs/openapi.json' });
}""",
        "why": (
            "O middleware de autenticacao de /docs so e registrado quando config.metricsToken "
            "esta preenchido. Como SWAGGER_ENABLED tem default true (env.validation.ts:74) e "
            "main.ts:23 chama setupSwagger sempre que essa flag esta ligada, um deploy de "
            "producao sem METRICS_TOKEN publica /docs e /docs/openapi.json abertamente. O "
            "proprio comentario no codigo afirma que o schema e um mapa da superficie de "
            "ataque, o que torna a lacuna contraditoria com a intencao declarada."
        ),
        "conditions": (
            "Producao com SWAGGER_ENABLED nao definido como false e METRICS_TOKEN vazio. "
            "Sem autenticacao."
        ),
        "impact": (
            "Reconhecimento. O documento descreve todas as 78 operacoes, parametros, codigos "
            "de erro e esquemas de autenticacao. Nao contem segredos nem dados de clientes, e "
            "muitas APIs publicam o OpenAPI deliberadamente - por isso a severidade e baixa."
        ),
        "fix": (
            "Desacoplar a protecao de /docs do METRICS_TOKEN usando uma variavel propria "
            "(por exemplo DOCS_TOKEN), ou forcar SWAGGER_ENABLED=false quando "
            "NODE_ENV=production na validacao de ambiente."
        ),
    },
    {
        "id": "F4",
        "category": "4. Segredos e padroes inseguros",
        "severity": "Media",
        "title": "docker-compose.yml fixa segredos de desenvolvimento e NODE_ENV=development, anulando todas as protecoes de producao",
        "file": "docker-compose.yml",
        "lines": "74, 81-83, 89 (api) e 107, 111-113, 116 (worker)",
        "snippet": """api:
  environment:
    NODE_ENV: development                 # <-- desliga o bloco de validacao de producao
    JWT_SECRET: dev-only-access-token-secret-change-me-0123456789
    JWT_REFRESH_SECRET: dev-only-refresh-token-secret-change-me-0123456789
    WEBHOOK_SIGNING_SECRET: dev-only-webhook-signing-secret-change-me-0123456789
    CORS_ORIGINS: '*'
    ALLOW_PRIVATE_WEBHOOK_TARGETS: 'true'   # <-- desativa a protecao SSRF""",
        "why": (
            "Os valores em si nao sao segredos reais - sao placeholders publicos, e "
            "env.validation.ts:96-100 os rejeita explicitamente. O problema e que essa "
            "rejeicao esta condicionada a NODE_ENV === 'production' (linha 88), e o proprio "
            "compose define NODE_ENV: development. O mecanismo de defesa fica, portanto, "
            "desarmado pelo arquivo que mais precisa dele. Quem subir este compose em um "
            "servidor obtem simultaneamente: chaves de assinatura JWT de conhecimento publico "
            "(permitindo forjar tokens de acesso de qualquer usuario e organizacao), CORS "
            "irrestrito, protecao SSRF desligada e a senha do PostgreSQL 'sentinelops' "
            "(linha 14)."
        ),
        "conditions": (
            "Requer que um operador execute docker compose up em um ambiente exposto. O "
            "cabecalho do arquivo diz 'Local development stack' e a secao Deployment do README "
            "orienta corretamente a construir a imagem e injetar variaveis reais - portanto e "
            "erro de operacao, nao um caminho explorado diretamente pelo atacante."
        ),
        "impact": (
            "Se ocorrer, comprometimento total da autenticacao: com JWT_SECRET conhecido, "
            "qualquer pessoa assina um access token valido para qualquer usuario de qualquer "
            "organizacao, contornando integralmente o isolamento de tenant."
        ),
        "fix": (
            "Mover os segredos do compose para um arquivo .env nao versionado referenciado via "
            "${JWT_SECRET:?erro} - a sintaxe :? faz o compose falhar se a variavel nao existir; "
            "e adicionar ao topo do arquivo um aviso explicito de que ele nao deve ser usado "
            "fora da maquina do desenvolvedor."
        ),
    },
    {
        "id": "F5",
        "category": "4. Segredos e padroes inseguros",
        "severity": "Media",
        "title": "Protecao do seed depende de NODE_ENV e nao do banco alvo; credenciais de demonstracao sao publicas",
        "file": "prisma/seed.ts",
        "lines": "32, 43-45, 717-727",
        "snippet": """const DEMO_PASSWORD = 'sentinelops-demo-2026';           // linha 32

if (process.env.NODE_ENV === 'production') {            // linha 43
  throw new Error('Refusing to seed demo data into a production database');
}
...
const demoApiKey = 'so_5e6564656d6f_sentinelops-demo-ingestion-key-0001';  // linha 718
await prisma.apiKey.create({
  data: { prefix: 'so_5e6564656d6f',
          keyHash: createHash('sha256').update(demoApiKey, 'utf8').digest('hex'),
          scopes: ['alerts:ingest', 'services:read'], ... } });""",
        "why": (
            "A protecao verifica NODE_ENV, uma variavel de shell ambiente, e nao o alvo real da "
            "operacao, que e DATABASE_URL. NODE_ENV normalmente esta definido dentro do "
            "container, nao no shell do operador: executar npm run db:seed em uma maquina de "
            "manutencao apontando DATABASE_URL para producao passa pela verificacao. O seed "
            "entao cria cinco usuarios com a senha publicada no repositorio e uma chave de API "
            "cujo valor em texto claro esta no codigo-fonte, sem expiracao e com escopos "
            "alerts:ingest e services:read. O seed ainda executa deleteMany na organizacao "
            "acme-engineering antes de recriar."
        ),
        "conditions": (
            "Requer que um operador execute o seed com DATABASE_URL apontando para um banco "
            "real e NODE_ENV ausente ou diferente de 'production'. Nao e acionavel por um "
            "atacante externo."
        ),
        "impact": (
            "Credenciais funcionais de valor publicamente conhecido plantadas em um banco real: "
            "cinco contas (incluindo uma OWNER) e uma chave de API valida, permitindo acesso "
            "imediato por qualquer pessoa que tenha lido o repositorio."
        ),
        "fix": (
            "Condicionar a protecao ao alvo e nao ao ambiente: abortar se DATABASE_URL nao "
            "apontar para localhost/127.0.0.1 ou se nao houver confirmacao explicita "
            "(por exemplo SEED_CONFIRM=yes). Gerar a chave de API de demonstracao "
            "aleatoriamente a cada execucao, imprimindo-a no console, em vez de fixa-la."
        ),
    },
    {
        "id": "F6",
        "category": "5. Entrada nao sanitizada",
        "severity": "Baixa",
        "title": "/metrics responde com Content-Type text/html e injeta HTML nao escapado a partir de rotulo controlado pelo usuario",
        "file": "src/metrics/metrics.controller.ts",
        "lines": "32-45 (Content-Type ausente) / src/metrics/metrics.service.ts:155-157 (getter correto nao usado)",
        "snippet": """// metrics.controller.ts - define apenas Cache-Control; sem Content-Type
@Header('Cache-Control', 'no-store')
async scrape(...): Promise<string> { return this.metrics.render(); }

// metrics.service.ts:155 - o valor correto existe e nunca e usado
get contentType(): string { return this.registry.contentType; }

// Resposta medida empiricamente durante a auditoria:
// Content-Type: text/html; charset=utf-8
// sentinelops_alerts_ingested_total{source="\\"> <script>alert(1)</script> <x y=\\"",
//                                   outcome="created"} 1""",
        "why": (
            "O handler retorna uma string e nao define Content-Type; o Express aplica seu "
            "padrao text/html. O rotulo source vem de IngestAlertDto.source, campo livre do "
            "corpo de POST /v1/alerts, e chega ao contador em alerts.service.ts nas linhas 77, "
            "102, 133 e 153. O prom-client escapa apenas barra invertida, quebra de linha e "
            "aspas duplas - os caracteres < e > passam intactos. Isso foi confirmado "
            "empiricamente, nao inferido: a linha renderizada acima e a saida real de /metrics."
        ),
        "conditions": (
            "Requer uma chave de API com escopo alerts:ingest em qualquer organizacao para "
            "plantar o rotulo, e que um operador abra /metrics em um navegador. A execucao de "
            "script e bloqueada pelo CSP efetivo do helmet (script-src 'self', "
            "script-src-attr 'none'), verificado na mesma medicao - o que reduz o impacto de "
            "XSS para injecao de HTML."
        ),
        "impact": (
            "Injecao de HTML em uma resposta declarada como HTML, permitindo falsificacao de "
            "conteudo e links de phishing na pagina que o operador consulta. A execucao de "
            "JavaScript inline esta mitigada pelo CSP; um deployment que enfraqueca o CSP, ou "
            "uma ferramenta que renderize esse conteudo sem CSP, elevaria o impacto a XSS "
            "armazenado."
        ),
        "fix": (
            "Definir o Content-Type correto usando o getter que ja existe: "
            "@Header('Content-Type', 'text/plain; version=0.0.4; charset=utf-8') ou escrever "
            "this.metrics.contentType na resposta. Isso encerra a classe inteira, porque o "
            "navegador deixa de interpretar o corpo como HTML."
        ),
    },
    {
        "id": "F7",
        "category": "5. Entrada nao sanitizada",
        "severity": "Media",
        "title": "Rotulo de metrica 'source' aceita valor livre do usuario, permitindo explosao de cardinalidade",
        "file": "src/alerts/dto/alert.dto.ts",
        "lines": "campo source (IsString/MinLength(1)/MaxLength(64), sem restricao de conteudo); uso em src/alerts/alerts.service.ts:77, 102, 133, 153",
        "snippet": """// alert.dto.ts - nenhuma restricao de conjunto de caracteres nem lista permitida
@IsString()
@MinLength(1)
@MaxLength(64)
source!: string;

// alerts.service.ts:133 - vai direto para o rotulo da metrica
this.metrics.alertsIngested.inc({ source: dto.source, outcome: 'created' });

// metrics.service.ts:9 - a invariante e afirmada no codigo, mas nao e imposta
// "Label discipline: every label here has a small, bounded set of values."
""",
        "why": (
            "Cada valor distinto de source cria uma nova serie temporal no registro do "
            "prom-client, que e mantido em memoria no processo da API pelo tempo de vida dele. "
            "Como o campo aceita qualquer string de ate 64 caracteres, um cliente autenticado "
            "pode gerar series ilimitadas enviando um source diferente por alerta. O limitador "
            "de taxa de ingestao (600/min por chave, por padrao) restringe o ritmo, mas nao o "
            "total acumulado. O codigo em metrics.service.ts:9 documenta a invariante oposta, "
            "confirmando que a exposicao nao e intencional."
        ),
        "conditions": (
            "Requer uma chave de API com escopo alerts:ingest, ou seja, qualquer cliente "
            "legitimo da plataforma. Sustentado ao longo de horas com o limite padrao."
        ),
        "impact": (
            "Degradacao de disponibilidade: crescimento ilimitado de memoria no processo da API "
            "(que roda com --max-old-space-size=384 na imagem de producao, tornando o OOM mais "
            "provavel) e aumento progressivo do tempo de scrape ate a falha da coleta. Afeta "
            "todos os tenants do deployment, nao apenas o originador."
        ),
        "fix": (
            "Mapear source para um conjunto fechado antes de usa-lo como rotulo: manter uma "
            "lista de fontes conhecidas (prometheus, datadog, grafana, ...) e colapsar "
            "qualquer outro valor em 'other'. Alternativamente, restringir o campo no DTO com "
            "@Matches(/^[a-z0-9-]{1,32}$/) e ainda assim limitar a cardinalidade no ponto de uso."
        ),
    },
    {
        "id": "F8",
        "category": "3. IDOR / autorizacao de objeto",
        "severity": "Baixa",
        "title": "Logout revoga uma familia de sessoes sem verificar se o refresh token pertence ao chamador",
        "file": "src/auth/auth.service.ts",
        "lines": "220-238 (e src/auth/session.service.ts:148-153)",
        "snippet": """async logout(refreshToken: string, organizationId: string, userId: string): Promise<void> {
  let family: string;
  try {
    family = this.tokens.verifyRefreshToken(refreshToken).fam;   // claims.sub ignorado
  } catch { return; }

  await this.sessions.revokeFamily(family, 'user_logout');       // sem filtro por usuario
  await this.audit.record({ organizationId, ..., actor: { type: ActorType.USER, id: userId } });
}

// session.service.ts:148
async revokeFamily(family: string, reason: string): Promise<void> {
  await this.prisma.session.updateMany({
    where: { family, revokedAt: null },        // <-- sem userId
    data: { revokedAt: new Date(), revokedReason: reason },
  });
}""",
        "why": (
            "O token de refresh carrega a claim sub com o id do usuario dono, e "
            "RefreshTokenClaims a declara em token.service.ts. O handler ignora essa claim e "
            "revoga a familia indicada sem comparar com o usuario autenticado, e revokeFamily "
            "filtra apenas por family. Um usuario A autenticado que possua um refresh token "
            "valido de um usuario B consegue encerrar todas as sessoes daquele dispositivo de B. "
            "Alem disso, a linha de auditoria e gravada na organizacao de A tendo A como ator, "
            "enquanto as sessoes revogadas pertencem a B - a trilha atribui a acao ao tenant "
            "errado."
        ),
        "conditions": (
            "Requer posse de um refresh token valido de outra pessoa. Quem ja tem esse token "
            "pode renovar sessoes de B diretamente, portanto isto nao e escalacao de "
            "privilegio; e uma verificacao de posse ausente (defesa em profundidade) e um erro "
            "de atribuicao na trilha de auditoria."
        ),
        "impact": (
            "Negacao de servico direcionada sobre as sessoes da vitima e registro de auditoria "
            "atribuido incorretamente a outra organizacao, prejudicando investigacoes."
        ),
        "fix": (
            "Comparar claims.sub com o userId autenticado antes de revogar e retornar sem efeito "
            "quando divergirem; adicionalmente, passar userId para revokeFamily e inclui-lo na "
            "clausula WHERE do updateMany."
        ),
    },
]

# ---------------------------------------------------------------------------
# Controles verificados como corretos
# ---------------------------------------------------------------------------

STRENGTHS = [
    (
        "Isolamento de tenant consistente nos servicos de dominio",
        "Das 165 chamadas Prisma em src/, todas as que atendem rotas de dominio incluem "
        "organizationId na clausula WHERE. Padrao verificado individualmente em "
        "services.service.ts:88, teams.service.ts:61, incidents.service.ts:222, "
        "alerts.service.ts:240, runbooks.service.ts:115, postmortems.service.ts:117, "
        "webhooks.service.ts:231 e dead-letter.service.ts:137.",
    ),
    (
        "Escritas usam updateMany/deleteMany com o tenant no predicado",
        "As mutacoes nao fazem update por id isolado: services.service.ts:113 e 140, "
        "teams.service.ts:80 e 119, webhooks.service.ts:109 e 149, "
        "escalation-policies.service.ts:158, api-keys.service.ts:91 e "
        "postmortems.service.ts:144 filtram por { id, organizationId }, de modo que um id de "
        "outro tenant simplesmente nao casa nenhuma linha.",
    ),
    (
        "Tenant nunca vem da requisicao",
        "Nenhuma rota aceita organizationId como parametro. As 12 controllers obtem o tenant "
        "via @CurrentOrg(), que le o principal verificado "
        "(auth/decorators/current-principal.decorator.ts). A unica ocorrencia de "
        "organizationId em um DTO esta em AuthTokensResponse (auth/dto/auth.dto.ts:141), que e "
        "DTO de resposta e nunca e vinculado a um corpo de requisicao.",
    ),
    (
        "Autorizacao negada por padrao e declarada por rota",
        "AuthenticationGuard, RateLimitGuard e PermissionsGuard sao registrados globalmente em "
        "app.module.ts. Todas as 78 operacoes foram enumeradas: todas as rotas de dominio "
        "declaram @RequirePermissions; as unicas sem permissao explicita sao as de "
        "autenticacao com escopo no proprio usuario (auth/me, auth/sessions, auth/logout) e as "
        "rotas @Public() (register, login, refresh, reset de senha, health, metrics).",
    ),
    (
        "Referencias cruzadas em corpos de requisicao sao validadas contra o tenant",
        "Atribuir incidente a um usuario (incidents.service.ts:591), vincular servico a time ou "
        "politica (services.service.ts:153 e 161) e definir alvos de escalonamento "
        "(escalation-policies.service.ts:213 e 220) verificam a pertinencia ao tenant antes de "
        "gravar. A chave estrangeira sozinha permitiria a referencia cruzada.",
    ),
    (
        "Recurso de outro tenant responde 404, nunca 403",
        "NotFoundError e usada de forma uniforme (common/errors/app-error.ts), com comentario "
        "explicando que um 403 confirmaria a existencia do id. A suite "
        "test/e2e/tenant-isolation.spec.ts exercita esse comportamento em todos os recursos.",
    ),
    (
        "Todos os parametros de rota sao validados",
        "Os 46 decorators @Param dos 12 controllers usam ParseUUIDPipe ou ParseIntPipe - "
        "contagem conferida: 46 de 46.",
    ),
    (
        "Chaves de API sao armazenadas apenas como hash",
        "api-keys.service.ts:64-74 grava keyHash = sha256(chave) e devolve o valor em claro "
        "uma unica vez. A verificacao usa comparacao em tempo constante (safeEqual, linha 111) "
        "e trata revogacao e expiracao. Coberto por test/unit/api-key-format.spec.ts.",
    ),
    (
        "Segredos de webhook sao cifrados em repouso e nunca serializados",
        "webhooks.service.ts usa AES-256-GCM com chave derivada por HKDF com purpose "
        "(crypto.util.ts) e expoe um unico mapeador toPublic (linha 224) que omite "
        "secretCipher, impedindo vazamento acidental por um controller.",
    ),
    (
        "Senhas com Argon2id e defesa contra enumeracao de contas",
        "password.service.ts usa Argon2id com os parametros da OWASP e mantem um hash real de "
        "descarte para igualar o tempo de resposta em contas inexistentes; "
        "test/unit/crypto.spec.ts afirma que esse caminho realmente consome CPU.",
    ),
    (
        "Sem injecao de SQL",
        "Existem apenas tres consultas SQL brutas - prisma.service.ts:43, "
        "incidents.service.ts:137 e outbox.service.ts:71 - todas com template tags do Prisma, "
        "que parametrizam. Nao ha concatenacao de string em SQL no codigo de producao.",
    ),
    (
        "Sem execucao dinamica de codigo",
        "Nao ha eval nem new Function em src/. A unica ocorrencia de .eval( e "
        "rate-limiter.service.ts:116, que e Redis EVAL de um script Lua constante com KEYS e "
        "ARGV parametrizados - nao ha interpolacao de entrada do usuario no script.",
    ),
    (
        "Protecao contra mass assignment",
        "common/validation/validation.pipe.ts habilita whitelist, forbidNonWhitelisted e "
        "forbidUnknownValues, de modo que uma propriedade nao declarada no DTO gera 400. "
        "Verificado por teste em test/unit/app-module.spec.ts.",
    ),
    (
        "Nenhum segredo real no historico Git",
        "Varredura dos 9 commits e 356 objetos com padroes de credenciais reais (AKIA, "
        "ghp_, xox, BEGIN PRIVATE KEY, sk_live, JWT). O unico acerto e um JWT deliberadamente "
        "invalido em test/e2e/authorization.spec.ts:279, cuja assinatura literal e "
        "'wrong-signature' - fixture de teste, nao credencial.",
    ),
    (
        "Placeholders publicos sao rejeitados em producao",
        "env.validation.ts:96-100 recusa qualquer segredo que ainda contenha dev-only, "
        "change-me, placeholder ou example quando NODE_ENV=production, e o job docker do CI "
        "(.github/workflows/ci.yml:165-177) verifica exatamente esse comportamento tentando "
        "subir a imagem com placeholders e exigindo que ela falhe.",
    ),
    (
        "Arquivos de credenciais versionados sao intencionalmente publicos",
        ".env.example contem apenas placeholders rotulados; .env.test contem valores de teste "
        "apontando para localhost, com comentario explicando que sao publicos de proposito; o "
        "workflow de CI usa credenciais efemeras de container. Nenhum deles e segredo real. "
        "O .gitignore ignora .env, e nenhum .env esta versionado (confirmado com git ls-files).",
    ),
    (
        "Categoria 5 sem superficie de frontend",
        "Nao ha frontend, motor de templates nem resposta HTML construida pela aplicacao. Os "
        "unicos sinks possiveis sao respostas de API em JSON, que o Nest serializa com "
        "Content-Type application/json. A excecao e /metrics, tratada em F6.",
    ),
]

NOT_APPLICABLE = [
    (
        "Categoria 2 - Privilegios aplicados apenas no navegador",
        "NAO APLICAVEL na forma literal. O repositorio nao contem frontend (nenhum React, Vue, "
        "Angular, Svelte ou Next nas dependencias) nem motor de templates, portanto nao "
        "existem gates de UI como isAdmin ou botoes desabilitados para confrontar com o "
        "backend. O equivalente no stack - garantir que toda rota privilegiada valide a "
        "permissao no servidor - foi auditado mesmo assim, com resultado correto: as 78 "
        "operacoes foram enumeradas e todas as rotas de dominio declaram @RequirePermissions, "
        "com guards registrados globalmente. Nenhum achado nesta categoria.",
    ),
    (
        "Categoria 5 - XSS no frontend",
        "NAO APLICAVEL a parte de frontend: nao ha innerHTML, dangerouslySetInnerHTML, v-html, "
        "renderizacao de Markdown nem bundle de frontend para inspecionar. A parte de backend "
        "da categoria foi auditada e produziu os achados F6 e F7.",
    ),
]

COVERAGE = [
    ("Arquivos TypeScript em src/ inspecionados", "110"),
    ("Linhas de codigo de producao", "~12.041"),
    ("Controllers inspecionados", "12 (todos)"),
    ("Operacoes HTTP enumeradas e conferidas", "78 (todas)"),
    ("Parametros de rota conferidos", "46 de 46 com pipe de validacao"),
    ("Chamadas de acesso a dados Prisma classificadas", "165 (todas em src/)"),
    ("Servicos de dominio inspecionados", "12 (alerts, api-keys, audit, auth, escalation, incidents, jobs, organizations, postmortems, runbooks, services, teams, webhooks)"),
    ("Workers de background inspecionados", "5 (escalation, notification, webhook-delivery, outbox-relay, maintenance)"),
    ("Commits varridos no historico Git", "9 (356 objetos)"),
    ("Arquivos de infraestrutura revisados", "Dockerfile, docker-compose.yml, .github/workflows/ci.yml, .dockerignore"),
    ("Sinks de frontend inspecionados", "0 - nao existe frontend no repositorio"),
    ("Testes executados durante a auditoria", "242 testes unitarios, 10 suites - todos passaram"),
    ("Testes de integracao e E2E", "NAO EXECUTADOS - exigem PostgreSQL e Redis, indisponiveis na maquina da auditoria"),
    ("Medicoes empiricas realizadas", "1 - Content-Type e escape de rotulos de /metrics (sonda temporaria, removida apos a medicao)"),
]

LIMITATIONS = [
    "As suites de integracao e E2E (134 testes em 9 arquivos) nao foram executadas durante "
    "esta auditoria porque a maquina nao dispoe de PostgreSQL, Redis nem Docker. As "
    "conclusoes sobre isolamento de tenant derivam de leitura do codigo e do rastreamento de "
    "cada consulta, nao da execucao desses testes.",
    "Nao houve teste dinamico de penetracao contra uma instancia em execucao. O unico "
    "comportamento medido em execucao foi o Content-Type e o escape de rotulos de /metrics, "
    "atraves de uma sonda temporaria sob Jest.",
    "A analise de historico Git cobre os 9 commits existentes neste repositorio local. Se o "
    "projeto for publicado apos reescrita de historico, a varredura deve ser repetida.",
]

RECOMMENDATIONS = [
    (
        "P1",
        "Exigir autenticacao em /metrics e /docs em producao",
        "F2, F3",
        "Sao as unicas exposicoes sem autenticacao alcancaveis por um atacante remoto na "
        "configuracao padrao. A correcao e uma condicao adicional no superRefine de "
        "env.validation.ts, de baixissimo custo e sem impacto funcional.",
    ),
    (
        "P2",
        "Limitar a cardinalidade do rotulo 'source' das metricas",
        "F7",
        "Unico achado com impacto de disponibilidade sobre todos os tenants, acionavel por "
        "qualquer cliente legitimo com chave de ingestao. A imagem de producao limita o heap a "
        "384 MB, o que torna o esgotamento mais rapido.",
    ),
    (
        "P3",
        "Definir o Content-Type correto em /metrics",
        "F6",
        "Correcao de uma linha que encerra toda a classe de injecao de HTML, usando um getter "
        "que ja existe no MetricsService e nunca foi ligado.",
    ),
    (
        "P4",
        "Condicionar a protecao do seed ao banco alvo e randomizar a chave de demonstracao",
        "F5",
        "Impacto alto se disparado, porem requer erro de operacao. Deve preceder qualquer uso "
        "real do projeto.",
    ),
    (
        "P5",
        "Externalizar os segredos do docker-compose e marcar o arquivo como exclusivo de desenvolvimento",
        "F4",
        "Mesma natureza de F5: consequencia severa, probabilidade dependente de erro humano. "
        "A sintaxe ${VAR:?} do compose transforma o erro silencioso em falha imediata.",
    ),
    (
        "P6",
        "Verificar a posse do refresh token no logout e escopar a revogacao por usuario",
        "F8",
        "Pre-condicao forte (posse de token alheio) e impacto limitado, mas a correcao e "
        "trivial e elimina a atribuicao incorreta na trilha de auditoria.",
    ),
    (
        "P7",
        "Escopar ou remover GET /v1/jobs/queues",
        "F1",
        "Vazamento apenas agregado, exigindo papel ADMIN. Menor prioridade, mas e a unica "
        "quebra do padrao de isolamento que o restante do codigo segue de forma consistente.",
    ),
]
