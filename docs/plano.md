# Plano de implementação

Tudo aqui é proposta inicial. Os itens marcados como **decisão** esperam confirmação do Ney antes de virar código.

## 1. Objetivo

Um provedor único de identidade e acesso para todos os sistemas da família:

- **Autenticação:** provar quem é a pessoa ou o sistema (senha, MFA, passkey, login social).
- **Autorização:** decidir o que ela pode fazer em cada sistema (papéis, permissões, escopos, organizações).
- **Frontend:** portal de login e consentimento, autoatendimento da conta e console administrativo.

Quem autentica também autoriza: o token emitido já carrega os papéis e escopos, e existe um endpoint de decisão para casos que o token não resolve.

## 2. Escopo

Dentro:
- Contas de usuário e de serviço (máquina a máquina).
- OAuth 2.1 e OpenID Connect como protocolo padrão com os demais sistemas.
- Papéis, permissões, escopos e organizações (multi-tenant).
- MFA, recuperação de conta, sessões e dispositivos.
- Auditoria de tudo que muda acesso.
- Console administrativo e portal do usuário.

Fora (fica no sistema de Cadastro): dados cadastrais completos da pessoa, documentos, endereços, histórico. A identidade guarda só o necessário para entrar: identificador, e-mail, credenciais, estado da conta e um identificador de pessoa que aponta para o Cadastro.

## 3. Arquitetura proposta

| Parte | Proposta | Motivo |
|---|---|---|
| Servidor de identidade | .NET 10, ASP.NET Core, ASP.NET Core Identity + OpenIddict | Mesma stack do trabalho e do outro projeto; OpenIddict é gratuito e implementa OIDC de verdade, o que é o objetivo de estudo |
| Banco | PostgreSQL em contêiner | Gratuito, bom para rodar em casa; o domínio não depende do banco |
| Cache e limites | Redis (a partir da fase de produção local) | Rate limit e bloqueio compartilhados entre instâncias |
| Frontend | Blazor Web App (portal e console), CSS próprio com componentes Razor | Segue a decisão de UI do outro projeto; autenticação por cookie no servidor, sem token no navegador |
| Mensageria | Outbox no banco e um broker (RabbitMQ) quando houver o segundo sistema | Eventos de usuário criado, desativado e papel alterado |
| Observabilidade | OpenTelemetry, logs estruturados, painel Grafana local | Rastrear um login entre sistemas |
| Infra local | Docker Compose (identidade, banco, redis, e-mail de teste) | Qualquer um sobe com um comando |
| Testes | xUnit, WebApplicationFactory, Testcontainers, Playwright para o frontend | Integração real desde o início |

**Decisão 1:** construir com OpenIddict (recomendado, aprende o protocolo) ou adotar Keycloak pronto e só integrar. Duende IdentityServer fica fora por exigir licença paga em uso comercial.
**Decisão 2:** PostgreSQL (recomendado) ou SQL Server, igual ao trabalho.
**Decisão 3:** Blazor (recomendado, coerente com o outro projeto) ou React no portal.

### Estrutura de pastas prevista

```
src/
  Identity.Api            servidor OIDC e endpoints administrativos
  Identity.Web            portal e console (frontend)
  Identity.Application    casos de uso
  Identity.Domain         regras e entidades
  Identity.Infrastructure dados, e-mail, cache, chaves
  Identity.Contracts      contratos públicos (DTOs, eventos, escopos)
tests/
  Identity.UnitTests
  Identity.IntegrationTests
  Identity.E2E
docs/
  adr/                    uma decisão de arquitetura por arquivo
deploy/
  docker-compose.yml
```

## 4. Fases

Cada fase vira uma fila de tarefas pequenas (uma branch e um PR cada), passando por testes, revisão e segurança.

| Fase | Entrega | Pronto quando |
|---|---|---|
| F0 Fundação | Solução, CI, Docker Compose, ADRs, regras de branch no GitHub, política de segurança, modelo de ameaças inicial | Um comando sobe o ambiente e o CI roda build, testes e varredura de segredos |
| F1 Contas | Registro, confirmação de e-mail, login, senha com Argon2id, bloqueio por tentativas, rate limit, recuperação de senha | Fluxo completo testado, sem enumeração de contas |
| F2 Protocolo | Authorization Code com PKCE, access token curto, refresh rotativo com detecção de reuso, JWKS com rotação de chaves, revogação e introspecção, client credentials | Um cliente de exemplo faz login e chama uma API protegida |
| F3 Autorização | Papéis, permissões, escopos por cliente, organizações, política de decisão e endpoint de checagem | Matriz de permissões testada, negação por padrão |
| F4 MFA | TOTP, códigos de recuperação, passkeys (WebAuthn), step-up para ações sensíveis | MFA obrigatório configurável por papel |
| F5 Frontend | Portal de login e consentimento, autoatendimento (senha, MFA, sessões), console de usuários, clientes, papéis | Responsivo, acessível (WCAG 2.2 AA) e testado ponta a ponta |
| F6 Auditoria | Registro imutável de eventos de acesso, painéis, alertas | Toda mudança de acesso rastreável a quem, quando e de onde |
| F7 Integração | Eventos por outbox, pacote cliente para os outros sistemas, login social como federação | O Cadastro (sistema 2) usa este sistema sem código especial |
| F8 Endurecimento | Revisão de segurança completa, backup e restauração testados, rotação de chaves ensaiada, LGPD | Checklist de produção fechado |

Ordem segura: F0 a F3 formam o mínimo utilizável pelo próximo sistema. F4 a F6 podem andar em paralelo depois disso.

## 5. Critérios gerais de pronto (valem para toda tarefa)

- Build, testes, formatação e varredura de segredos e dependências verdes.
- Casos negativos de segurança nos testes (acesso sem permissão, token vencido, reuso de refresh, entrada inválida).
- Sem dados pessoais em logs; segredos só em variáveis de ambiente ou cofre.
- Contrato OpenAPI atualizado quando a API muda.
- Revisão independente e revisão de segurança aprovadas antes do merge na `develop`.

## 6. Riscos principais

| Risco | Mitigação |
|---|---|
| Autenticação caseira com falha sutil | Usar bibliotecas maduras (Identity, OpenIddict), seguir OAuth 2.1 e OWASP ASVS, não inventar criptografia |
| Chaves de assinatura vazadas ou nunca rotacionadas | Rotação planejada, chaves fora do repositório, JWKS com sobreposição |
| Ponto único de falha para todos os sistemas | Tokens curtos validados localmente (sem chamar o servidor a cada requisição), health checks, plano de recuperação |
| Escopo crescer sem fim | Fases fechadas, uma tarefa por vez, decisões registradas em ADR |

## 7. Perguntas abertas

1. Decisões 1, 2 e 3 da seção 3.
2. Haverá login social (Google, Microsoft) na primeira versão ou só depois?
3. O modelo de organização é multi-tenant de verdade (várias empresas isoladas) ou uma única organização com departamentos?
4. Qual o ambiente final: só local com Docker, ou também uma hospedagem na nuvem?
